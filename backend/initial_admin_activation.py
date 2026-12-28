"""Protected Step 43 workers. No HTTP, general authentication or session endpoints."""

import base64
import hashlib
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol
from uuid import UUID, uuid4

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from .lifecycle_authority import pin, revision

from .activation_crypto import (
    MFAKeyCustody,
    VerificationUnavailable,
    dummy_password_hash,
    new_token,
    open_factor,
    password_bytes,
    seal_factor,
    token_digest,
    totp_counter,
    verify_password,
)


_CHALLENGE = b"FA_ACT_CHALLENGE_V1"
_HANDLE = b"FA_ACT_HANDLE_V1"
_ROUTINES = {
    "login_password": frozenset({"operator_password", "operator_password_result", "admin_login_password", "admin_login_password_passed", "admin_login_password_failed"}),
    "login_mfa": frozenset({"operator_factor", "operator_finish", "admin_login_factor", "admin_login_totp_failed", "finish_admin_login"}),
    "login_session": frozenset({"operator_logout", "admin_session_action"}),
    "role_admin": frozenset({"admin_role_list", "admin_role_user", "admin_role_change"}),
    "facility_admin": frozenset({"admin_facility_read", "admin_facility_change", "organization_profile"}),
    "manual_gate": frozenset({"admin_manual_gate_command"}),
    "gate_outcome": frozenset({"start_gate_simulation", "finish_gate_simulation", "record_gate_simulation_observation"}),
    "gate_history": frozenset({"admin_gate_command_history", "admin_gate_event_history"}),
    "notify_preferences": frozenset({"subject_notification_preferences", "change_notification_preference"}),
    "notify_verify": frozenset({"notification_destination", "verify_notification_destination"}),
    "notify_history": frozenset({"admin_notification_history"}),
    "notify_delivery": frozenset({"generate_notifications", "claim_notification", "prepare_notification", "finish_notification"}),
    "notify_receipts": frozenset({"record_notification_receipt"}),
    "subscription_admin": frozenset({"admin_entitlement_read", "admin_access_plan_change", "admin_subscription_change"}),
    "permission_admin": frozenset({"admin_permission_read", "admin_permission_change"}),
    "device_admin": frozenset({"admin_device_read", "admin_device_change"}),
    "device_identity": frozenset({"enroll_device", "verify_device"}),
    "bio_evidence": frozenset({"record_biometric_evidence"}),
    "bio_consent": frozenset({"apply_biometric_consent"}),
    "bio_admin": frozenset({"admin_biometric_list", "admin_biometric_template"}),
    "face_enrollment_evidence": frozenset({"record_facial_enrollment_evidence"}),
    "face_enrollment": frozenset({"preflight_facial_enrollment", "persist_facial_enrollment"}),
    "recognition_reader": frozenset({"snapshot_facial_recognition", "revalidate_facial_recognition"}),
    "biometric_authorization": frozenset({"authorize_facial_access", "authorize_facial_access_with_simulated_command"}),
    "terminal_evidence": frozenset({"record_terminal_password_evidence"}),
    "terminal_setup": frozenset({"apply_terminal_password"}),
    "terminal_verify": frozenset({"begin_terminal_password", "finish_terminal_password"}),
    "terminal_proof": frozenset({"consume_terminal_password"}),
    "access_decision": frozenset({"authorize_terminal_access", "authorize_terminal_access_with_simulated_command"}),
    "history_reader": frozenset({"operator_history", "admin_access_history", "admin_audit_history", "admin_access_statistics"}),
    "user_admin": frozenset({
        "admin_user_create", "admin_user_list", "admin_user_get", "admin_user_profile",
        "admin_user_lifecycle", "admin_user_contact_read", "admin_user_contact_write",
    }),
    "enrollment_approval": frozenset({"authorize_initial_admin_enrollment"}),
    "enrollment": frozenset({"enroll_initial_admin_password"}),
    "platform": frozenset({
        "issue_initial_admin_activation", "redeem_initial_admin_activation",
        "close_initial_admin_activation", "get_initial_admin_activation_status",
        "hold_initial_admin_activation", "get_initial_admin_activation_hold_status",
    }),
    "password": frozenset({
        "claim_initial_admin_password", "record_initial_admin_password_verified",
        "record_initial_admin_password_failure",
    }),
    "mfa": frozenset({
        "claim_initial_admin_totp_setup", "store_initial_admin_totp",
        "claim_initial_admin_totp_verification", "record_initial_admin_totp_failure",
        "confirm_totp_and_activate_initial_admin", "revoke_closed_pending_totp",
    }),
}


class ActivationTransactionError(Exception):
    """Reconcile the exact flow through the platform before deciding how to proceed."""

    def __init__(self, message: str, sqlstate: str | None = None, correlation_id: UUID | None = None):
        super().__init__(message)
        self.sqlstate = sqlstate
        self.correlation_id = correlation_id


class ActivationDatabase:
    """Construct separately for each worker using that worker's database identity."""

    def __init__(self, connect: Callable[[], psycopg.Connection], authority: str, *, scalar: bool = False):
        self._connect = connect
        self.authority = authority
        self._allowed = _ROUTINES[authority]
        self._scalar = scalar

    def check_revision(self, org, expected=None):
        if revision(org) is not None:
            with self._connect() as conn, conn.transaction():
                pin(conn, org, expected)
        return revision(org)

    def call(self, routine: str, *arguments, statement_timeout_ms: int | None = None):
        if routine not in self._allowed:
            raise ValueError("Routine outside this worker's authority")
        query = sql.SQL("SELECT * FROM {}.{}({})").format(
            sql.Identifier("faceaccess_api"),
            sql.Identifier(routine),
            sql.SQL(", ").join(sql.Placeholder() for _ in arguments),
        )
        correlation = next((value for value in arguments[1:] if isinstance(value, UUID)), None)
        if routine == "hold_initial_admin_activation":
            correlation = arguments[4]
        try:
            with self._connect() as conn:
                if conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
                    raise ActivationTransactionError("Activation requires a fresh transaction")
                with conn.transaction():
                    conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                    if self.authority in {"history_reader", "manual_gate", "gate_outcome", "gate_history", "notify_history",
                                          "notify_preferences", "notify_verify", "notify_delivery", "notify_receipts"}:
                        conn.execute("SET LOCAL statement_timeout = '2s'")
                    if self.authority in {"recognition_reader", "biometric_authorization"}:
                        timeout = 2000 if statement_timeout_ms is None else min(2000, statement_timeout_ms)
                        if timeout <= 0:
                            raise ActivationTransactionError("Recognition deadline expired")
                        conn.execute("SELECT set_config('statement_timeout', %s, true)", (f"{timeout}ms",))
                    if routine != "record_notification_receipt":
                        pin(conn, arguments[1] if routine == "admin_session_action" else arguments[0])
                    with conn.cursor(row_factory=dict_row) as cur:
                        result = cur.execute(query, arguments).fetchone()
                        if result is None:
                            if routine == "admin_user_contact_read":
                                return None
                            raise ActivationTransactionError("Activation returned no result")
            return result[routine] if self._scalar and routine != "admin_user_contact_read" else result
        except psycopg.Error as error:
            # SQL diagnostics may contain parameter or row values. Do not surface them.
            raise ActivationTransactionError(
                "Activation transaction could not be confirmed", error.sqlstate, correlation
            ) from None


class Admission(Protocol):
    def reserve(
        self, operation: str, trusted_source: object, organization: int
    ) -> AbstractContextManager[bool]:
        """Return a shared, fail-closed admission decision and hold the worker resource slot."""


@dataclass(frozen=True)
class ApprovedSubject:
    organization_id: int
    user_id: int
    provisioning_id: UUID
    enrollment_id: UUID
    evidence: UUID
    proofing_operator: UUID
    approving_operator: UUID
    legacy_ref: UUID | None = None
    legacy_profile: str | None = None
    delivery_recipient: UUID | None = None
    applicant: UUID | None = None


class PlatformAuthority(Protocol):
    def verify(self, purpose: str, evidence: object) -> ApprovedSubject:
        """Check current independent identity proof and operator authority for this purpose."""

    def deliver(self, subject: ApprovedSubject, flow: UUID, challenge: str) -> None:
        """Deliver once via the established protected channel for the verified subject."""


@dataclass(frozen=True)
class BrowserHandle:
    token: str = field(repr=False)
    expires_at: datetime


@dataclass(frozen=True)
class PendingFactor:
    # This one-time value is for an authenticated, local no-store handoff only.
    seed_base32: str = field(repr=False)


class _Worker:
    def __init__(self, database: ActivationDatabase, admission: Admission, authority: str):
        if database.authority != authority:
            raise ValueError("Incorrect activation worker authority")
        self._db = database
        self._admission = admission


class PlatformActivation(_Worker):
    def __init__(self, database: ActivationDatabase, admission: Admission, identity: PlatformAuthority):
        super().__init__(database, admission, "platform")
        self._identity = identity

    def issue(self, evidence: object) -> UUID | None:
        subject = self._identity.verify("activation_issue", evidence)
        flow, challenge = uuid4(), new_token()
        result = self._db.call(
            "issue_initial_admin_activation", subject.organization_id, flow, subject.user_id,
            subject.provisioning_id, subject.enrollment_id,
            token_digest(_CHALLENGE, subject.organization_id, flow, challenge),
            subject.evidence, subject.proofing_operator, subject.approving_operator,
            subject.legacy_ref, subject.legacy_profile,
        )
        if result["code"] != "CREATED":
            return None
        try:
            self._identity.deliver(subject, flow, challenge)
        except Exception:
            closed = self._db.call(
                "close_initial_admin_activation", subject.organization_id, flow, result["version"],
                "HANDOFF_LOST", subject.approving_operator, subject.evidence,
            )
            if closed["code"] != "CLOSED":
                status = self._db.call("get_initial_admin_activation_status", subject.organization_id, flow)
                if status["state"] == "ACTIVATED":
                    return flow
                if status["code"] != "CLOSED":
                    closed = self._db.call(
                        "close_initial_admin_activation", subject.organization_id, flow, status["version"],
                        "HANDOFF_LOST", subject.approving_operator, subject.evidence,
                    )
                    if closed["code"] != "CLOSED":
                        raise ActivationTransactionError(
                            "Lost handoff requires platform reconciliation", correlation_id=flow
                        ) from None
            raise VerificationUnavailable("Activation challenge handoff failed") from None
        return flow

    def redeem(self, source: object, org: int, flow: UUID, challenge: str) -> str | None:
        handle = self.redeem_for_browser(source, org, flow, challenge)
        return handle.token if handle else None

    def redeem_for_browser(self, source: object, org: int, flow: UUID, challenge: str) -> BrowserHandle | None:
        with self._admission.reserve("challenge", source, org) as admitted:
            if not admitted:
                return None
            try:
                digest = token_digest(_CHALLENGE, org, flow, challenge)
            except ValueError:
                return None
            handle = new_token()
            changed = self._db.call(
                "redeem_initial_admin_activation", org, flow, digest, token_digest(_HANDLE, org, flow, handle)
            )
            return BrowserHandle(handle, changed["expires_at"]) if changed["code"] == "ADVANCED" else None

    def reconcile_handoff(self, evidence: object, flow: UUID) -> str:
        """Resolve a known lost handoff with fresh, independently authorized evidence."""
        subject = self._identity.verify("activation_cancel", evidence)
        status = self._db.call("get_initial_admin_activation_status", subject.organization_id, flow)
        if status["user_id"] != subject.user_id:
            return "DENIED"
        if status["code"] in ("CLOSED", "ACTIVATED"):
            return status["code"]
        closed = self._db.call(
            "close_initial_admin_activation", subject.organization_id, flow, status["version"],
            "HANDOFF_LOST", subject.approving_operator, subject.evidence,
        )
        if closed["code"] != "CLOSED":
            raise ActivationTransactionError("Lost handoff requires platform reconciliation", correlation_id=flow)
        return "CLOSED"

    def hold(self, evidence: object, hold_id: UUID) -> bool:
        subject = self._identity.verify("activation_hold", evidence)
        result = self._db.call(
            "hold_initial_admin_activation", subject.organization_id, subject.user_id, subject.provisioning_id,
            subject.enrollment_id, hold_id, subject.evidence, subject.proofing_operator, subject.approving_operator,
        )
        return result["code"] == "HELD"


class PasswordActivation(_Worker):
    def __init__(self, database: ActivationDatabase, admission: Admission):
        super().__init__(database, admission, "password")
        self._dummy: str | None = None

    def verify(self, source: object, org: int, flow: UUID, handle: str, password: str) -> str | None:
        rotated = self.verify_for_browser(source, org, flow, handle, password)
        return rotated.token if rotated else None

    def verify_for_browser(
        self, source: object, org: int, flow: UUID, handle: str, password: str,
    ) -> BrowserHandle | None:
        with self._admission.reserve("password", source, org) as admitted:
            if not admitted:
                return None
            try:
                digest = token_digest(_HANDLE, org, flow, handle)
                password_bytes(password, "UTF8_EXACT_V1")
            except ValueError:
                return None
            claim = self._db.call("claim_initial_admin_password", org, flow, digest)
            if claim["code"] != "CLAIMED":
                if self._dummy is None:
                    self._dummy = dummy_password_hash()
                verify_password(self._dummy, password, "UTF8_NFC_V1")
                return None
            args = (org, flow, digest, claim["version"], claim["claim_id"], claim["password_credential_id"])
            reason = "BAD_PASSWORD"
            try:
                verified = verify_password(claim["secret_hash"], password, claim["password_input_profile"])
            except ValueError:
                verified = False
            except VerificationUnavailable:
                verified, reason = False, "VERIFIER_UNAVAILABLE"
            if not verified:
                self._db.call("record_initial_admin_password_failure", *args, reason)
                return None
            next_handle = new_token()
            result = self._db.call(
                "record_initial_admin_password_verified", *args, token_digest(_HANDLE, org, flow, next_handle)
            )
            return BrowserHandle(next_handle, result["expires_at"]) if result["code"] == "ADVANCED" else None


class MFAActivation(_Worker):
    def __init__(
        self, database: ActivationDatabase, admission: Admission, custody: MFAKeyCustody,
        clocks_healthy: Callable[[], bool],
    ):
        super().__init__(database, admission, "mfa")
        self._custody = custody
        self._clocks_healthy = clocks_healthy

    def setup(self, source: object, org: int, flow: UUID, handle: str) -> PendingFactor | None:
        with self._admission.reserve("totp_setup", source, org) as admitted:
            if not admitted:
                return None
            try:
                digest = token_digest(_HANDLE, org, flow, handle)
            except ValueError:
                return None
            claim = self._db.call("claim_initial_admin_totp_setup", org, flow, digest)
            if claim["code"] != "CLAIMED":
                return None
            args = (org, flow, digest, claim["version"], claim["claim_id"])
            factor = uuid4()
            try:
                if not self._clocks_healthy():
                    raise VerificationUnavailable("Unhealthy activation clock")
                seed, envelope, key_ref = seal_factor(self._custody, org, claim["user_id"], factor)
            except Exception:
                self._db.call("record_initial_admin_totp_failure", *args, None, None, "VERIFIER_UNAVAILABLE")
                return None
            result = self._db.call("store_initial_admin_totp", *args, factor, envelope, key_ref)
            if result["code"] != "ADVANCED":
                return None
            return PendingFactor(base64.b32encode(seed).decode("ascii"))

    def verify(self, source: object, org: int, flow: UUID, handle: str, code: str) -> bool:
        with self._admission.reserve("totp_verify", source, org) as admitted:
            if not admitted:
                return False
            try:
                digest = token_digest(_HANDLE, org, flow, handle)
            except ValueError:
                return False
            claim = self._db.call("claim_initial_admin_totp_verification", org, flow, digest)
            if claim["code"] != "CLAIMED":
                return False
            args = (org, flow, digest, claim["version"], claim["claim_id"],
                    claim["factor_credential_id"], claim["mfa_factor_id"])
            envelope, key_ref = claim["mfa_secret_encrypted"], claim["mfa_key_ref"]
            reason = "BAD_TOTP"
            try:
                server_time = claim["server_time"]
                if not self._clocks_healthy() or abs((datetime.now(timezone.utc) - server_time).total_seconds()) > 5:
                    raise VerificationUnavailable("Unhealthy activation clock")
                seed = open_factor(self._custody, org, claim["user_id"], claim["mfa_factor_id"], envelope, key_ref)
                counter = totp_counter(seed, code, server_time.timestamp())
            except Exception:
                reason, counter = "VERIFIER_UNAVAILABLE", None
            if counter is None:
                self._db.call("record_initial_admin_totp_failure", *args, reason)
                return False
            result = self._db.call(
                "confirm_totp_and_activate_initial_admin", *args, hashlib.sha256(envelope).digest(), key_ref, counter
            )
            return result["code"] == "ACTIVATED"
