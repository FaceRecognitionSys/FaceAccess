"""Permission administration dispatch restricted to two reviewed database routines."""

from datetime import datetime, time
from uuid import UUID

from .activation_crypto import VerificationUnavailable


def _parse(fields, name, parser):
    value = fields.get(name)
    return parser(value) if value is not None else None


class PermissionManagement:
    def __init__(self, database, admission, source):
        self.db, self.admission, self.source = database, admission, source

    def __call__(self, operation, *, org, sid, actor, expires, **fields):
        if operation not in ("get", "list", "create", "update", "suspend", "revoke"):
            raise VerificationUnavailable("Permission operation denied")
        with self.admission.reserve("permission_admin", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            return self._call(operation, (org, sid, actor, expires), fields)

    def _call(self, operation, binding, fields):
        target, zone, user, plan = (fields.get(name) for name in ("permission_id", "zone_id", "user_id", "plan_id"))
        if operation in ("get", "list"):
            return self.db.call("admin_permission_read", *binding, target, fields.get("after"), zone, user, plan,
                                fields.get("status"), fields.get("period_state"))
        return self.db.call("admin_permission_change", *binding, operation, UUID(fields["request_id"]), target,
                            _parse(fields, "expected_updated_at", datetime.fromisoformat), zone, user, plan,
                            _parse(fields, "start_at", datetime.fromisoformat), _parse(fields, "end_at", datetime.fromisoformat),
                            _parse(fields, "start_time", time.fromisoformat), _parse(fields, "end_time", time.fromisoformat))
