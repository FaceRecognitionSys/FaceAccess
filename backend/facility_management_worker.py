"""Facilities worker dispatch limited to the two reviewed database routines."""

from datetime import datetime
from uuid import UUID

from .activation_crypto import VerificationUnavailable

_IDS = {"location": "location_id", "zone": "zone_id", "access_point": "access_point_id"}
_PARENTS = {"zone": "location_id", "access_point": "zone_id"}


class FacilityManagement:
    def __init__(self, database, admission, source):
        self.db, self.admission, self.source = database, admission, source

    def __call__(self, operation, *, org, sid, actor, expires, **fields):
        kind, _, verb = operation.partition(":")
        if (kind not in _IDS and operation not in ("organization:get", "organization:update")) or verb not in ("get", "list", "create", "update", "deactivate"):
            raise VerificationUnavailable("Facility operation denied")
        with self.admission.reserve("facility_admin", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            return self._call(kind, verb, (org, sid, actor, expires), fields)

    def _call(self, kind, verb, binding, fields):
        if kind == "organization":
            return self.db.call("organization_profile", *binding,
                                UUID(fields["request_id"]) if verb == "update" else None,
                                datetime.fromisoformat(fields["expected_updated_at"]) if verb == "update" else None,
                                fields.get("name"), fields.get("address"))
        target = fields.get(_IDS[kind])
        parent = fields.get(_PARENTS.get(kind))
        if verb in ("get", "list"):
            return self.db.call("admin_facility_read", *binding, kind, target, fields.get("after"),
                                fields.get("prefix"), fields.get("effective_active"), parent)
        expected = fields.get("expected_updated_at")
        detail = fields.get("address") if kind == "location" else fields.get("description")
        return self.db.call("admin_facility_change", *binding, kind, verb, UUID(fields["request_id"]), target,
                            datetime.fromisoformat(expected) if expected is not None else None, parent, fields.get("name"),
                            detail, fields.get("time_zone"), fields.get("type"))
