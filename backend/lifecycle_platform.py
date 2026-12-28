"""Restricted lifecycle worker. No HTTP surface or production connection."""
from datetime import datetime, timezone
from hashlib import sha256
from time import monotonic, sleep
from uuid import UUID

import jwt
from psycopg.rows import tuple_row

from .platform_approval import check_pair


def transaction(db, query, params, *, deadline=None):
    info = db.info
    if (info.dbname != "faceaccess_role_test" or info.host != "127.0.0.1" or info.port == 5432
            or not db.autocommit or info.transaction_status != 0):
        raise PermissionError("Fresh isolated database connection required")
    with db.transaction(), db.cursor(row_factory=tuple_row) as cur:
        cur.execute("SET LOCAL statement_timeout='1s'")
        result = cur.execute(query, params).fetchone()[0]
        if deadline is not None and monotonic() >= deadline:
            raise TimeoutError("Drain deadline elapsed")
        return result


class Platform:
    def __init__(self, db, operator_key, reviewer_key):
        self.db = db
        self.keys = dict(operator_key=operator_key, reviewer_key=reviewer_key)
        self.deadlines = {}

    def status(self, request):
        return transaction(self.db, "SELECT lifecycle.status(%s,%s)", (request.organization, request.request_id))

    def change(self, request, operator, reviewer, *, finish=False):
        start = monotonic()
        key = request.organization, request.request_id
        if finish and start >= self.deadlines.get(key, 0):
            return False
        if not check_pair(request, operator, reviewer, **self.keys):
            return False
        claims = [jwt.decode(token, public, algorithms=["EdDSA"], audience="platform-lifecycle",
                             issuer="isolated-platform") for token, public in
                  ((operator, self.keys["operator_key"]), (reviewer, self.keys["reviewer_key"]))]
        expires = datetime.fromtimestamp(min(row["exp"] for row in claims), timezone.utc)
        digest = sha256((operator + ":" + reviewer).encode("ascii")).digest()
        if not request.revision.isdecimal() or str(int(request.revision)) != request.revision:
            return False
        result = transaction(self.db, "SELECT lifecycle.change(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                             (*key, int(request.revision), request.action, UUID(claims[0]["sub"]),
                              UUID(claims[1]["sub"]), digest, expires, finish),
                             deadline=self.deadlines[key] if finish else None)
        if result and request.action == "suspend" and not finish:
            self.deadlines[key] = start + 15
        elif result:
            self.deadlines.pop(key, None)
        return result

    def drain(self, request, operator, reviewer, reap):
        deadline = self.deadlines.get((request.organization, request.request_id), 0)
        attempted = False
        while monotonic() < deadline:
            terminate = not attempted and monotonic() >= deadline - 5
            attempted |= terminate
            reap(request.organization, terminate=terminate)
            try:
                if self.change(request, operator, reviewer, finish=True):
                    return True
            except TimeoutError:
                return False
            sleep(max(0, min(.05, deadline-monotonic())))
        return False
