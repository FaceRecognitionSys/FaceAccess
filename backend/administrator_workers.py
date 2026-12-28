"""Isolated administrator workers and their request-local authenticated proof handoff."""

from decimal import Decimal
from threading import Lock, Thread
from time import monotonic, time
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from .activation_crypto import (
    VerificationUnavailable,
    dummy_password_hash,
    new_token,
    open_factor,
    password_bytes,
    token_digest,
    totp_counter,
    verify_password,
)
from .activation_runtime import (
    HISTORY_RESPONSE_LIMIT, PrivateClient, RemoteAdmission, RemoteCustody, TrustedClock, USER_ADMIN_RESPONSE_LIMIT, serve,
)
from .history_worker import HistoryWorker
from .gate_history import GateHistoryWorker
from .facility_management_worker import FacilityManagement
from .lifecycle_authority import revision
from .manual_gate import ManualGateManagement
from .initial_admin_activation import ActivationDatabase
from .permission_management_worker import PermissionManagement
from .device_management_worker import DeviceAdministration, DeviceVerification
from .biometric_management_worker import BiometricAdministration, BiometricConsent
from .terminal_password import TerminalCredentialSetup, TerminalPasswordVerifier, TerminalProofConsumer
from .access_decision import TerminalAccessDecision
from .subscription_management_worker import SubscriptionManagement
from .user_management_worker import UserManagement

_ADMIN_REFRESH = b"FA_ADMIN_REFRESH_V1"
_REFRESH_DOMAIN_ID = UUID("71b57326-8b0d-4e9e-bc81-344973ca3258")


def refresh_digest(org: int, token: str) -> bytes:
    return token_digest(_ADMIN_REFRESH, org, _REFRESH_DOMAIN_ID, token)


class _OneLogin:
    """One pending proof visible only to the MFA worker's private password peer."""

    def __init__(self):
        self._lock = Lock()
        self._pending = None

    def stage(self, operation, *, attempt, org, binding, deadline, epoch=None):
        if operation != "stage":
            raise VerificationUnavailable("Proof operation denied")
        attempt_id = UUID(attempt)
        if not attempt_id.int or binding["org"] != org or epoch != revision(org):
            raise VerificationUnavailable("Proof binding denied")
        with self._lock:
            now = monotonic()
            if self._pending is not None and self._pending[0] > now:
                return False
            self._pending = (now + 30, attempt_id, org, binding, deadline)
            return True

    def take(self, attempt, org):
        with self._lock:
            pending = self._pending
            if pending is None:
                return None
            until, bound_attempt, bound_org, binding, deadline = pending
            if until <= monotonic():
                self._pending = None
                return None
            if bound_attempt != attempt or bound_org != org:
                return None
            self._pending = None
            return binding, deadline


class _LoginPassword:
    def __init__(self, database, admission, peer, source):
        self.db, self.admission, self.peer, self.source = database, admission, peer, source
        self._dummy = None

    def __call__(self, operation, *, org, username, password):
        operator = operation == "operator_password"
        if not operator and operation != "password":
            raise VerificationUnavailable("Password operation denied")
        if not isinstance(username, str) or not 0 < len(username) <= 100:
            return None
        try:
            password_bytes(password, "UTF8_EXACT_V1")
        except ValueError:
            return None
        with self.admission.reserve("password", self.source, org) as admitted:
            if not admitted:
                return None
            attempt = uuid4()
            row = self.db.call("operator_password" if operator else "admin_login_password", org, username, attempt)
            if row is None:
                if self._dummy is None:
                    self._dummy = dummy_password_hash()
                verify_password(self._dummy, password, "UTF8_NFC_V1")
                return None
            binding = row["binding"]
            verified = verify_password(row["phc"], password, binding["profile"])
            deadline = Decimal(str(row["deadline"]))
            if operator:
                current = self.db.call("operator_password_result", org, Jsonb(binding), attempt, deadline, verified)
            elif verified:
                current = self.db.call("admin_login_password_passed", org, Jsonb(binding), attempt, deadline)
            else:
                self.db.call("admin_login_password_failed", org, Jsonb(binding), attempt)
                return None
            if current is None:
                return None
            staged = self.peer.call("stage", attempt=str(attempt), org=org, binding=current, deadline=row["deadline"], epoch=revision(org))
            return str(attempt) if staged is True else None


class _LoginMfa:
    def __init__(self, database, admission, custody, clock, pending, source):
        self.db, self.admission, self.custody = database, admission, custody
        self.clock, self.pending, self.source = clock, pending, source

    def __call__(self, operation, *, org, attempt, code):
        operator = operation == "operator_totp"
        if not operator and operation != "totp":
            raise VerificationUnavailable("MFA operation denied")
        attempt_id = UUID(attempt)
        proof = self.pending.take(attempt_id, org)
        if proof is None:
            return None
        binding, deadline = proof
        if operator != (binding.get("purpose") == "operator"):
            return None
        with self.admission.reserve("totp_verify", self.source, org) as admitted:
            if not admitted or not self.clock():
                return None
            factor = self.db.call("operator_factor" if operator else "admin_login_factor", org, Jsonb(binding), attempt_id)
            if factor is None:
                return None
            # Compare database time with this worker too, as in Step 43.
            if abs(time() - factor["time"]) > 5:
                return None
            seed = open_factor(self.custody, org, binding["user"], UUID(factor["factor"]),
                               bytes.fromhex(factor["envelope"]), factor["key_ref"])
            counter = totp_counter(seed, code, factor["time"])
            if operator:
                return self.db.call("operator_finish", org, Jsonb(binding), attempt_id, counter)
            if counter is None:
                self.db.call("admin_login_totp_failed", org, Jsonb(binding), attempt_id)
                return None
            refresh = new_token()
            session = self.db.call("finish_admin_login", org, Jsonb(binding), attempt_id, Decimal(str(deadline)), counter,
                                   refresh_digest(org, refresh))
            return {"session": session, "refresh": refresh} if session is not None else None


class _LoginSessions:
    def __init__(self, database, admission, source):
        self.db, self.admission, self.source = database, admission, source

    def __call__(self, operation, *, org, sid=None, user=None, token=None):
        if operation not in ("probe", "refresh", "logout", "operator_logout"):
            raise VerificationUnavailable("Session operation denied")
        with self.admission.reserve("session", self.source, org) as admitted:
            if not admitted:
                raise VerificationUnavailable("Session admission denied")
            if operation == "operator_logout":
                return self.db.call("operator_logout", org, sid, user)
            try:
                old = refresh_digest(org, token) if token is not None else None
            except ValueError:
                # Malformed cookies identify no refresh family. Let refresh deny and logout clear the cookie.
                return None
            replacement = new_token() if operation == "refresh" else None
            new = refresh_digest(org, replacement) if replacement is not None else None
            result = self.db.call("admin_session_action", operation, org, sid, user, old, new)
            if operation == "refresh" and result is not None:
                return {"session": result, "refresh": replacement}
            return result


class _RoleAdministration:
    def __init__(self, database, admission, source):
        self.db, self.admission, self.source = database, admission, source

    def __call__(self, operation, *, org, sid, user, expires, after=None, target=None,
                 request_id=None, expected=None, proposed=None):
        with self.admission.reserve("role_admin", self.source, org) as admitted:
            if not admitted:
                raise VerificationUnavailable("Administration admission denied")
            if operation == "list":
                return self.db.call("admin_role_list", org, sid, user, expires, after)
            if operation == "user":
                return self.db.call("admin_role_user", org, sid, user, expires, target)
            if operation not in ("create", "update", "delete", "assign"):
                raise VerificationUnavailable("Administration operation denied")
            return self.db.call("admin_role_change", org, sid, user, expires, UUID(request_id), operation, target,
                                Jsonb(expected) if expected is not None else None,
                                Jsonb(proposed) if proposed is not None else None)


def run_login_worker(role, connection, admission_channel, db_options, *, source,
                     proof_channel=None, custody_channel=None, simulated_commands=False):
    """The supervisor gives the password/MFA peer pipe to those workers only."""
    admission_client = PrivateClient(admission_channel)
    admission = RemoteAdmission(admission_client)
    with ConnectionPool(kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1, open=True,
                        check=ConnectionPool.check_connection) as pool:
        db = ActivationDatabase(pool.connection, role, scalar=True)
        if role == "login_password" and proof_channel is not None and custody_channel is None:
            dispatch = _LoginPassword(db, admission, PrivateClient(proof_channel), source)
        elif role == "login_mfa" and proof_channel is not None and custody_channel is not None:
            pending = _OneLogin()
            clock = TrustedClock(lambda: admission_client.call("clock"))
            dispatch = _LoginMfa(db, admission, RemoteCustody(PrivateClient(custody_channel)), clock, pending, source)
            Thread(target=serve, args=(proof_channel, pending.stage), daemon=True).start()
        elif role == "login_session" and proof_channel is None and custody_channel is None:
            dispatch = _LoginSessions(db, admission, source)
        elif role == "role_admin" and proof_channel is None and custody_channel is None:
            dispatch = _RoleAdministration(db, admission, source)
        elif role == "user_admin" and proof_channel is None and custody_channel is not None:
            dispatch = UserManagement(db, admission, PrivateClient(custody_channel), source)
            serve(connection, dispatch, response_limit=USER_ADMIN_RESPONSE_LIMIT)
            return
        elif role == "facility_admin" and proof_channel is None and custody_channel is None:
            dispatch = FacilityManagement(db, admission, source)
            serve(connection, dispatch, response_limit=USER_ADMIN_RESPONSE_LIMIT)
            return
        elif role == "manual_gate" and proof_channel is None and custody_channel is None:
            dispatch = ManualGateManagement(db, admission, source)
            serve(connection, dispatch, response_limit=USER_ADMIN_RESPONSE_LIMIT)
            return
        elif role == "subscription_admin" and proof_channel is None and custody_channel is None:
            dispatch = SubscriptionManagement(db, admission, source)
            serve(connection, dispatch, response_limit=USER_ADMIN_RESPONSE_LIMIT)
            return
        elif role == "permission_admin" and proof_channel is None and custody_channel is None:
            dispatch = PermissionManagement(db, admission, source)
            serve(connection, dispatch, response_limit=USER_ADMIN_RESPONSE_LIMIT)
            return
        elif role == "device_admin" and proof_channel is None and custody_channel is None:
            dispatch = DeviceAdministration(db, admission, source)
            serve(connection, dispatch, response_limit=USER_ADMIN_RESPONSE_LIMIT)
            return
        elif role == "device_identity" and proof_channel is None and custody_channel is None:
            dispatch = DeviceVerification(db, admission, source)
        elif role == "bio_admin" and proof_channel is None and custody_channel is not None:
            dispatch = BiometricAdministration(db, admission, PrivateClient(custody_channel), source)
            serve(connection, dispatch, response_limit=USER_ADMIN_RESPONSE_LIMIT)
            return
        elif role == "bio_consent" and proof_channel is None and custody_channel is None:
            dispatch = BiometricConsent(db, admission, source)
        elif role == "terminal_setup" and proof_channel is None and custody_channel is None:
            dispatch = TerminalCredentialSetup(db, admission, source)
        elif role == "terminal_verify" and proof_channel is None and custody_channel is None:
            dispatch = TerminalPasswordVerifier(db, admission, source)
        elif role == "terminal_proof" and proof_channel is None and custody_channel is None:
            dispatch = TerminalProofConsumer(db)
        elif role == "access_decision" and proof_channel is None and custody_channel is None:
            dispatch = TerminalAccessDecision(db, admission, source, simulated_commands=simulated_commands)
        elif role == "gate_history" and proof_channel is None and custody_channel is None:
            serve(connection, GateHistoryWorker(db, admission, source), response_limit=HISTORY_RESPONSE_LIMIT)
            return
        elif role == "history_reader" and proof_channel is None and custody_channel is None:
            dispatch = HistoryWorker(db, admission, source)
            serve(connection, dispatch, response_limit=HISTORY_RESPONSE_LIMIT)
            return
        else:
            raise VerificationUnavailable("Invalid administrator worker configuration")
        serve(connection, dispatch)
