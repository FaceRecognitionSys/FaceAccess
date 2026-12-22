"""Restricted Step 47 routine dispatch, with contact cryptography outside SQL transactions."""

import base64
from datetime import datetime
from uuid import UUID

from .activation_crypto import VerificationUnavailable

_PROFILE = ("first_name", "last_name", "username")
_LIFECYCLE = {"suspend": ("SUSPEND", True), "reactivate": ("REACTIVATE", False), "delete": ("SOFT_DELETE", None)}


class UserManagement:
    def __init__(self, database, admission, custody, source):
        self.db, self.admission, self.custody, self.source = database, admission, custody, source

    def __call__(self, operation, *, org, sid, actor, expires, **fields):
        with self.admission.reserve("user_admin", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            return self._call(operation, (org, sid, actor, expires), fields)

    def _call(self, operation, binding, fields):
        if operation == "list":
            return self.db.call("admin_user_list", *binding, fields["after"], fields["active"], fields["prefix"])
        target = fields.get("user_id")
        if operation == "get":
            return self.db.call("admin_user_get", *binding, target)
        request = UUID(fields["request_id"])
        if operation == "create":
            return self.db.call("admin_user_create", *binding, request, fields["role_id"], *(fields[name] for name in _PROFILE))
        if operation == "contact/read":
            channel = fields["channel"]
            record = self.db.call("admin_user_contact_read", *binding, request, target, channel)
            if record is None:
                return None
            envelope = record["envelope"]
            if envelope is not None:
                encoded = base64.b64encode(envelope).decode("ascii")
                if self.custody.call("authenticate", org=binding[0], user=target, channel=channel, value=encoded) is not True:
                    raise VerificationUnavailable("Contact authentication failed")
            return {"channel": channel, "present": envelope is not None, "verified": record["verified_at"] is not None}
        revision = datetime.fromisoformat(fields["expected_updated_at"])
        if operation == "profile":
            return self.db.call("admin_user_profile", *binding, request, target, revision, *(fields[name] for name in _PROFILE))
        if operation in _LIFECYCLE:
            lifecycle, active = _LIFECYCLE[operation]
            return self.db.call("admin_user_lifecycle", *binding, request, lifecycle, target, revision,
                                fields["expected_active"] if active is None else active)
        if operation == "contact/write":
            channel, value = fields["channel"], fields["value"]
            envelope = None
            if value is not None:
                encoded = self.custody.call("seal", org=binding[0], user=target, channel=channel, value=value)
                envelope = base64.b64decode(encoded, validate=True)
            return self.db.call("admin_user_contact_write", *binding, request, target, revision, channel, envelope)
        raise VerificationUnavailable("User management operation denied")
