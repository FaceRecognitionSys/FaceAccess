"""Private dispatch to the bounded history and access statistics routines."""

from datetime import date, datetime

from .activation_crypto import VerificationUnavailable

_ROUTINES = {
    "operator_history": ("operator_history", ("access_point_id", "result")),
    "access": ("admin_access_history", ("user_id", "access_point_id", "result", "authentication_method")),
    "audit": ("admin_audit_history", ("action", "outcome", "actor_type", "actor_user_id")),
}


class HistoryWorker:
    def __init__(self, db, admission, source):
        self.db, self.admission, self.source = db, admission, source

    def __call__(self, operation, *, org, sid, actor, expires, **fields):
        if operation != "statistics" and operation not in _ROUTINES:
            raise VerificationUnavailable("History operation denied")
        with self.admission.reserve("history_reader", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            if operation == "statistics":
                return self.db.call(
                    "admin_access_statistics", org, sid, actor, expires,
                    date.fromisoformat(fields["from_date"]), date.fromisoformat(fields["to_date"]),
                    fields["time_zone"], fields["access_point_id"], fields["authentication_method"], fields["breakdown"],
                )
            routine, names = _ROUTINES[operation]
            cursor = fields["cursor"]
            return self.db.call(
                routine, org, sid, actor, expires,
                datetime.fromisoformat(fields["from_at"]), datetime.fromisoformat(fields["to_at"]),
                datetime.fromisoformat(cursor["occurred_at"]) if cursor else None,
                cursor["record_id"] if cursor else None,
                *(fields[name] for name in names),
            )
