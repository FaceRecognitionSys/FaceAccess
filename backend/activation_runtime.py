"""Local isolated admission, private IPC, custody and trusted clock adapters."""

import base64
import ipaddress
import json
import secrets
import time
from collections import deque
from contextlib import contextmanager
from threading import Lock

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .activation_crypto import VerificationUnavailable

_MAX_MESSAGE = 8192
# One 50-profile page can contain three 100-character Unicode fields per row.
USER_ADMIN_RESPONSE_LIMIT = 128 * 1024
HISTORY_RESPONSE_LIMIT = 64 * 1024
_SOURCE_WINDOW = 300
_TENANT_WINDOW = 60
_KDF_OPERATIONS = {"password", "initial_enrollment", "terminal_password", "terminal_enrollment"}
_KEY_REF = "faceaccess-local-totp-v1"
_AAD_PREFIX = b"FA_TOTP_V1"
_ROLE_OPERATIONS = {
    "platform": {"challenge"},
    "password": {"password"},
    "login_password": {"password"},
    "login_mfa": {"totp_verify"},
    "login_session": {"session"},
    "role_admin": {"role_admin"},
    "user_admin": {"user_admin"},
    "facility_admin": {"facility_admin"},
    "manual_gate": {"manual_gate"},
    "subscription_admin": {"subscription_admin"},
    "permission_admin": {"permission_admin"},
    "device_admin": {"device_admin"},
    "device_identity": {"device_identity"},
    "bio_admin": {"bio_admin"},
    "bio_consent": {"bio_consent"},
    "terminal_setup": {"terminal_enrollment", "terminal_revocation"},
    "terminal_verify": {"terminal_password"},
    "terminal_proof": set(),
    "access_decision": {"access_decision"},
    "history_reader": {"history_reader"},
    "gate_history": {"gate_history"},
    "enrollment": {"initial_enrollment"},
    "mfa": {"totp_setup", "totp_verify"},
}


def send(connection, value, limit=_MAX_MESSAGE):
    payload = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()
    if len(payload) > limit:
        raise VerificationUnavailable("Local message exceeds limit")
    connection.send_bytes(payload)


def receive(connection, limit=_MAX_MESSAGE):
    return json.loads(connection.recv_bytes(limit))


class PrivateClient:
    """One inherited OS channel, one in-flight request and no pickle on the wire."""

    def __init__(self, connection, *, request_limit=_MAX_MESSAGE, response_limit=_MAX_MESSAGE):
        self._connection = connection
        self._lock = Lock()
        self._request_limit = request_limit
        self._response_limit = response_limit

    def call(self, operation, **parameters):
        with self._lock:
            try:
                send(self._connection, {"operation": operation, **parameters}, self._request_limit)
                if not self._connection.poll(8):
                    raise TimeoutError
                response = receive(self._connection, self._response_limit)
                if response["ok"] is True:
                    return response["result"]
                raise VerificationUnavailable("Local operation denied")
            except (OSError, ValueError, EOFError, KeyError, TypeError):
                self._connection.close()
                raise VerificationUnavailable("Local provider unavailable") from None


def serve(connection, dispatch, *, request_limit=_MAX_MESSAGE, response_limit=_MAX_MESSAGE):
    """The supervisor gives each separately spawned peer only its scoped endpoints."""
    with connection:
        while True:
            try:
                request = receive(connection, request_limit)
                try:
                    response = {"ok": True, "result": dispatch(**request)}
                except Exception:
                    response = {"ok": False}
                finally:
                    del request
                try:
                    send(connection, response, response_limit)
                finally:
                    del response
            except (EOFError, OSError, ValueError):
                return


class SharedAdmission:
    """Single isolated coordinator. Cold starts wait out the longest rate window."""

    def __init__(self, *, monotonic=time.monotonic, reference=time.time, password_slots=2):
        if type(password_slots) is not int or not 1 <= password_slots <= 2:
            raise ValueError("Expected one or two isolated password slots")
        self._time = monotonic
        self._reference = reference
        self._ready_at = monotonic() + _SOURCE_WINDOW
        self._requests = deque()
        self._leases = {}
        self._lock = Lock()
        self._password_slots = password_slots

    def bind(self, role, worker):
        operations = _ROLE_OPERATIONS[role]

        def dispatch(operation, *, stage=None, source=None, organization=None):
            with self._lock:
                if operation == "clock" and role in ("mfa", "login_mfa"):
                    return self._reference()
                if operation == "release":
                    self._leases.pop(worker, None)
                    return True
                if operation != "reserve" or stage not in operations or worker in self._leases:
                    return False
                if not isinstance(source, str):
                    return False
                try:
                    address = ipaddress.ip_address(source)
                    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                        address = address.ipv4_mapped
                    network = str(ipaddress.ip_network((address, 32 if address.version == 4 else 64), strict=False))
                except ValueError:
                    return False
                if type(organization) is not int or not 0 < organization < 2**63:
                    return False
                now = self._time()
                if now < self._ready_at:
                    return False
                while self._requests and self._requests[0][0] <= now - _SOURCE_WINDOW:
                    self._requests.popleft()
                if (len(self._requests) >= 300
                    or sum(source == network for _, source, _ in self._requests) >= 30
                    or sum(tenant == organization and ts > now - _TENANT_WINDOW
                           for ts, _, tenant in self._requests) >= 100
                    or len(self._leases) >= 8
                    or stage in _KDF_OPERATIONS and sum(value in _KDF_OPERATIONS for value in self._leases.values())
                       >= self._password_slots):
                    return False
                self._leases[worker] = stage
                self._requests.append((now, network, organization))
                return True
        return dispatch

    def worker_exited(self, worker):
        """Release a disconnected worker's slot only after its process has exited."""
        with self._lock:
            self._leases.pop(worker, None)


class RemoteAdmission:
    def __init__(self, client):
        self._client = client

    @contextmanager
    def reserve(self, operation, trusted_source, organization, *, report_unavailable=False):
        try:
            granted = self._client.call("reserve", stage=operation, source=trusted_source, organization=organization)
        except VerificationUnavailable:
            if report_unavailable:
                raise
            granted = False
        if granted is not True:
            yield False
            return
        try:
            yield True
        finally:
            try:
                self._client.call("release")
            except VerificationUnavailable:
                # The coordinator retains the lease until the supervisor observes process exit.
                pass


def _decode(value):
    return base64.b64decode(value, validate=True)


def custody_provider(connection, wrapping_key):
    """MFA-only inherited endpoint. Its wrapping key never enters a worker."""
    cipher = AESGCM(wrapping_key)

    def dispatch(operation, *, context, value, key_ref=None):
        aad = _decode(context)
        data = _decode(value)
        if not (len(aad) == 46 and aad.startswith(_AAD_PREFIX) and aad.endswith(b"TOTP")):
            raise VerificationUnavailable("Invalid factor binding")
        if operation == "wrap" and len(data) == 32 and key_ref is None:
            nonce = secrets.token_bytes(12)
            result = nonce + cipher.encrypt(nonce, data, aad)
        elif operation == "unwrap" and key_ref == _KEY_REF and len(data) == 60:
            result = cipher.decrypt(data[:12], data[12:], aad)
        else:
            raise VerificationUnavailable("Custody operation denied")
        return base64.b64encode(result).decode("ascii")

    serve(connection, dispatch)


class RemoteCustody:
    def __init__(self, client):
        self._client = client

    def _call(self, operation, value, context, **parameters):
        return _decode(self._client.call(
            operation, value=base64.b64encode(value).decode("ascii"),
            context=base64.b64encode(context).decode("ascii"), **parameters,
        ))

    def wrap(self, data_key, context):
        return _KEY_REF, self._call("wrap", data_key, context)

    def unwrap(self, key_ref, wrapped, context):
        return self._call("unwrap", wrapped, context, key_ref=key_ref)


class TrustedClock:
    """Compare local UTC to an injected trusted reference and monotonic time."""

    def __init__(self, reference, *, wall=time.time, monotonic=time.monotonic):
        self._reference = reference
        self._wall = wall
        self._monotonic = monotonic
        self._last = None
        self._unsafe = False
        self._lock = Lock()

    def __call__(self):
        with self._lock:
            try:
                now = self._wall()
                steady = self._monotonic()
                if self._last is not None:
                    last, last_steady = self._last
                    self._unsafe |= now < last or steady < last_steady or abs((now - last) - (steady - last_steady)) > 5
                self._last = now, steady
                return not self._unsafe and abs(now - self._reference()) <= 5
            except Exception:
                return False
