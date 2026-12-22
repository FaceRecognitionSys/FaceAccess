"""Explicit worker entry point for the isolated Step 43 deployment."""

from uuid import UUID

from psycopg_pool import ConnectionPool

from .activation_crypto import VerificationUnavailable
from .activation_handoff import ApprovalRequest
from .activation_runtime import PrivateClient, RemoteAdmission, RemoteCustody, TrustedClock, serve
from .initial_admin_activation import ActivationDatabase, BrowserHandle, MFAActivation, PasswordActivation, PlatformActivation


def _handle_result(handle: BrowserHandle | None):
    if handle is None:
        return None
    return {"token": handle.token, "expires_at": handle.expires_at.isoformat()}


def run_activation_worker(role, connection, admission_channel, custody_channel, db_options, *, source, authority=None):
    """Spawn with only the role's pool credentials and its own inherited channels."""
    admission_client = PrivateClient(admission_channel)
    admission = RemoteAdmission(admission_client)
    with ConnectionPool(
        kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1, open=True,
        check=ConnectionPool.check_connection,
    ) as pool:
        database = ActivationDatabase(pool.connection, role)
        if role == "platform" and authority is not None and custody_channel is None:
            platform = PlatformActivation(database, admission, authority)

            def dispatch(operation, *, org=None, flow=None, value=None):
                if operation == "issue":
                    if not isinstance(value, dict) or set(value) != {"appointment", "proof", "approval"}:
                        raise VerificationUnavailable("Independent approval required")
                    evidence = ApprovalRequest(**{key: UUID(reference) for key, reference in value.items()})
                    issued = platform.issue(evidence)
                    return str(issued) if issued else None
                if operation == "redeem":
                    return _handle_result(platform.redeem_for_browser(source, org, UUID(flow), value))
                if operation == "status":
                    status = database.call("get_initial_admin_activation_status", org, UUID(flow))
                    return {field: status[field] for field in ("code", "state", "version", "close_reason")}
                raise VerificationUnavailable("Operation outside worker authority")

        elif role == "password" and authority is None and custody_channel is None:
            password = PasswordActivation(database, admission)

            def dispatch(operation, *, org, flow, handle, value):
                if operation == "verify_password":
                    return _handle_result(password.verify_for_browser(source, org, UUID(flow), handle, value))
                raise VerificationUnavailable("Operation outside worker authority")

        elif role == "mfa" and authority is None and custody_channel is not None:
            clock = TrustedClock(lambda: admission_client.call("clock"))
            mfa = MFAActivation(database, admission, RemoteCustody(PrivateClient(custody_channel)), clock)

            def dispatch(operation, *, org, flow, handle, value=None):
                if operation == "setup":
                    factor = mfa.setup(source, org, UUID(flow), handle)
                    return factor.seed_base32 if factor else None
                if operation == "verify_totp":
                    return mfa.verify(source, org, UUID(flow), handle, value)
                raise VerificationUnavailable("Operation outside worker authority")

        else:
            raise VerificationUnavailable("Invalid isolated worker configuration")
        serve(connection, dispatch)
