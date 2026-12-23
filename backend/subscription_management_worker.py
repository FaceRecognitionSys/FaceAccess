"""Bounded access-plan and subscription dispatch over authenticated private IPC."""

from datetime import datetime
from uuid import UUID

from .activation_crypto import VerificationUnavailable

_OPERATIONS = {
    "plan": {"list", "get", "create", "update", "retire"},
    "term": {"list", "get", "create", "renew", "suspend", "revoke"},
}


def _timestamp(value):
    return datetime.fromisoformat(value) if value is not None else None


class SubscriptionManagement:
    def __init__(self, database, admission, source):
        self.db, self.admission, self.source = database, admission, source

    def __call__(self, operation, *, org, sid, actor, expires, **fields):
        kind, _, verb = operation.partition(":")
        if verb not in _OPERATIONS.get(kind, ()):
            raise VerificationUnavailable("Subscription operation denied")
        with self.admission.reserve("subscription_admin", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            return self._call(kind, verb, (org, sid, actor, expires), fields)

    def _call(self, kind, verb, binding, fields):
        plan = fields.get("plan_id")
        user = fields.get("user_id")
        term = fields.get("user_access_plan_id")
        if verb in ("list", "get"):
            resource = "access_plan" if kind == "plan" else "user_access_plan"
            target = plan if kind == "plan" else term
            return self.db.call("admin_entitlement_read", *binding, resource, target, fields.get("after"),
                                fields.get("prefix"), fields.get("active"), user, plan if kind == "term" else None,
                                fields.get("derived_state"))
        request = UUID(fields["request_id"])
        expected = _timestamp(fields.get("expected_updated_at"))
        if kind == "plan":
            return self.db.call("admin_access_plan_change", *binding, verb, request, plan, expected,
                                fields.get("name"), fields.get("description"), fields.get("duration_days"),
                                fields.get("price"), fields.get("currency_code"))
        return self.db.call("admin_subscription_change", *binding, verb, request, term, expected, user, plan,
                            _timestamp(fields.get("start_at")), _timestamp(fields.get("end_at")), fields.get("close_open_term", False))
