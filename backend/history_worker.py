"""Private dispatch to the two bounded history routines."""

from datetime import datetime

from .activation_crypto import VerificationUnavailable

_ROUTINES = {
    "access": ("admin_access_history", ("user_id", "access_point_id", "result", "authentication_method")),
    "audit": ("admin_audit_history", ("action", "outcome", "actor_type", "actor_user_id")),
}


class HistoryWorker:
    def __init__(self, db, admission, source):
        self.db, self.admission, self.source = db, admission, source

    def __call__(self, operation, *, org, sid, actor, expires, from_at, to_at, cursor, **filters):
        if operation not in _ROUTINES:
            raise VerificationUnavailable("History operation denied")
        routine, names = _ROUTINES[operation]
        with self.admission.reserve("history_reader", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            return self.db.call(
                routine, org, sid, actor, expires,
                datetime.fromisoformat(from_at), datetime.fromisoformat(to_at),
                datetime.fromisoformat(cursor["occurred_at"]) if cursor else None,
                cursor["record_id"] if cursor else None,
                *(filters[name] for name in names),
            )
