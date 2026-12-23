"""Separate restricted worker dispatchers for device administration and identity."""

import base64
import hashlib
from datetime import datetime
from uuid import UUID

from .activation_crypto import VerificationUnavailable, new_token


def enrollment_digest(token):
    raw = base64.urlsafe_b64decode(token + "=")
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).decode("ascii") != token + "=":
        raise ValueError("Invalid enrollment secret")
    return hashlib.sha256(raw).digest()


class DeviceAdministration:
    def __init__(self, database, admission, source):
        self.db, self.admission, self.source = database, admission, source

    def __call__(self, operation, *, org, sid, actor, expires, **fields):
        if operation not in ("register", "list", "get", "update", "authorize-enrollment", "retire"):
            raise VerificationUnavailable("Device administration operation denied")
        with self.admission.reserve("device_admin", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            return self._call(operation, (org, sid, actor, expires), fields)

    def _call(self, operation, binding, fields):
        target, point, kind = (fields.get(name) for name in ("device_id", "access_point_id", "device_type"))
        if operation in ("list", "get"):
            return self.db.call("admin_device_read", *binding, target, fields.get("after"), point, kind,
                                fields.get("lifecycle"))
        token = new_token() if operation == "authorize-enrollment" else None
        fingerprint = bytes.fromhex(fields["fingerprint"]) if token is not None else None
        digest = enrollment_digest(token) if token is not None else None
        result = self.db.call("admin_device_change", *binding, operation, UUID(fields["request_id"]), target,
                              fields.get("expected_revision"), point, kind, fields.get("name"),
                              fields.get("serial_number"), fields.get("firmware_version"), fingerprint, digest)
        if result is not None and token is not None:
            return {**result, "enrollment_secret": token}
        return result


class DeviceVerification:
    def __init__(self, database, admission, source):
        self.db, self.admission, self.source = database, admission, source

    def __call__(self, operation, *, org, device, fingerprint, certificate_expiry, digest=None):
        if operation not in ("enroll", "identity"):
            raise VerificationUnavailable("Device verification operation denied")
        with self.admission.reserve("device_identity", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            binding = (org, device, bytes.fromhex(fingerprint), datetime.fromisoformat(certificate_expiry))
            if operation == "identity" and digest is None:
                return self.db.call("verify_device", *binding)
            if operation == "enroll" and digest is not None:
                return self.db.call("enroll_device", *binding, bytes.fromhex(digest))
            raise VerificationUnavailable("Device verification operation denied")
