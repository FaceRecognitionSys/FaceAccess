"""Explicit worker entry point for the isolated Step 43 deployment."""

import base64
from threading import Thread
from uuid import UUID

from psycopg_pool import ConnectionPool

from .activation_crypto import VerificationUnavailable
from .activation_handoff import ApprovalRequest, EnrollmentReceiver
from .activation_qr import render_qr
from .activation_runtime import PrivateClient, RemoteAdmission, RemoteCustody, TrustedClock, serve
from .initial_admin_activation import ActivationDatabase, ApprovedSubject, BrowserHandle, MFAActivation, PasswordActivation, PlatformActivation


_UUID_FIELDS = frozenset({
    "provisioning_id", "enrollment_id", "evidence", "proofing_operator",
    "approving_operator", "legacy_ref", "delivery_recipient", "applicant",
})


def _handle_result(handle: BrowserHandle | None):
    if handle is None:
        return None
    return {"token": handle.token, "expires_at": handle.expires_at.isoformat()}


def run_activation_worker(role, connection, admission_channel, custody_channel, db_options, *, source, authority=None, control_channel=None):
    """Spawn with only the role's pool credentials and its own inherited channels."""
    admission_client = PrivateClient(admission_channel)
    admission = RemoteAdmission(admission_client)
    with ConnectionPool(
        kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1, open=True,
        check=ConnectionPool.check_connection,
    ) as pool:
        database = ActivationDatabase(pool.connection, role)
        if role == "platform" and authority is not None and custody_channel is None and control_channel is not None:
            platform = PlatformActivation(database, admission, authority)

            def control(operation, *, org=None, flow=None, value=None):
                if operation in ("issue", "hold", "reconcile"):
                    if not isinstance(value, dict) or set(value) != {"appointment", "proof", "approval"}:
                        raise VerificationUnavailable("Independent approval required")
                    evidence = ApprovalRequest(**{key: UUID(reference) for key, reference in value.items()})
                    if operation == "hold":
                        return platform.hold(evidence, UUID(flow))
                    if operation == "reconcile":
                        return platform.reconcile_handoff(evidence, UUID(flow))
                    issued = platform.issue(evidence)
                    return str(issued) if issued else None
                if operation in ("status", "expire"):
                    status = database.call("get_initial_admin_activation_status", org, UUID(flow))
                    if operation == "expire" and status["code"] == "ADVANCED":
                        status = database.call(
                            "close_initial_admin_activation", org, UUID(flow), status["version"], "DEADLINE", None, None,
                        )
                    return {field: status[field] for field in ("code", "state", "version", "close_reason")}
                raise VerificationUnavailable("Operation outside worker authority")

            def dispatch(operation, *, org=None, flow=None, value=None):
                if operation == "redeem":
                    return _handle_result(platform.redeem_for_browser(source, org, UUID(flow), value))
                raise VerificationUnavailable("Operation outside browser authority")

        elif role == "password" and authority is None and custody_channel is None and control_channel is None:
            password = PasswordActivation(database, admission)

            def dispatch(operation, *, org, flow, handle, value):
                if operation == "verify_password":
                    return _handle_result(password.verify_for_browser(source, org, UUID(flow), handle, value))
                raise VerificationUnavailable("Operation outside worker authority")

        elif role == "mfa" and authority is None and custody_channel is not None:
            clock = TrustedClock(lambda: admission_client.call("clock"))
            mfa = MFAActivation(database, admission, RemoteCustody(PrivateClient(custody_channel)), clock)

            def control(operation, *, org, flow):
                if operation != "cleanup":
                    raise VerificationUnavailable("Operation outside worker authority")
                return database.call("revoke_closed_pending_totp", org, UUID(flow))["code"]

            def dispatch(operation, *, org, flow, handle, value=None):
                if operation == "setup_image" and control_channel is not None:
                    factor = mfa.setup(source, org, UUID(flow), handle)
                    return base64.b64encode(render_qr(factor.seed_base32)).decode("ascii") if factor else None
                if operation == "setup" and control_channel is None:
                    factor = mfa.setup(source, org, UUID(flow), handle)
                    return factor.seed_base32 if factor else None
                if operation == "verify_totp":
                    return mfa.verify(source, org, UUID(flow), handle, value)
                raise VerificationUnavailable("Operation outside worker authority")

        elif role == "enrollment" and authority is not None and custody_channel is None and control_channel is not None:
            receiver = EnrollmentReceiver(database, authority, admission)

            def dispatch(operation, *, org, flow, handle, value):
                if operation != "enroll":
                    raise VerificationUnavailable("Operation outside browser authority")
                return receiver.enroll(source, org, UUID(flow), handle, value)

            def control(operation, *, digest, subject=None):
                binding = bytes.fromhex(digest)
                if len(binding) != 32:
                    raise VerificationUnavailable("Invalid enrollment grant")
                if operation == "install":
                    receiver.install(binding, ApprovedSubject(**{
                        key: UUID(value) if key in _UUID_FIELDS and value is not None else value
                        for key, value in subject.items()
                    }))
                elif operation == "discard":
                    receiver.discard(binding)
                else:
                    raise VerificationUnavailable("Operation outside grant authority")

        else:
            raise VerificationUnavailable("Invalid isolated worker configuration")
        if control_channel is not None:
            Thread(target=serve, args=(control_channel, control), daemon=True).start()
        serve(connection, dispatch)
