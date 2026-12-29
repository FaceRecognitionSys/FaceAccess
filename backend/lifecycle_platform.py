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
        self.termination_requested = set()
        self.bindings = {}

    def status(self, request):
        return transaction(self.db, "SELECT lifecycle.status(%s,%s)", (request.organization, request.request_id))

    def change(self, request, operator, reviewer, *, finish=False):
        start = monotonic()
        key = request.organization, request.request_id
        if finish and start >= self.deadlines.get(key, 0):
            return False
        if not check_pair(request, operator, reviewer, **self.keys):
            return False
        try:
            claims = [jwt.decode(token, public, algorithms=["EdDSA"], audience="platform-lifecycle",
                                 issuer="isolated-platform") for token, public in
                      ((operator, self.keys["operator_key"]), (reviewer, self.keys["reviewer_key"]))]
        except jwt.PyJWTError:
            # Expiry between preflight and extracting the reservation is denial.
            return False
        expires = datetime.fromtimestamp(min(row["exp"] for row in claims), timezone.utc)
        digest = sha256((operator + ":" + reviewer).encode("ascii")).digest()
        if (not isinstance(request.revision, str) or not 1 <= len(request.revision) <= 19
                or not request.revision.isascii() or not request.revision.isdecimal()
                or request.revision.startswith("0") or int(request.revision) >= 2**63-1):
            return False
        result = transaction(self.db, "SELECT lifecycle.change(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                             (*key, int(request.revision), request.action, UUID(claims[0]["sub"]),
                              UUID(claims[1]["sub"]), digest, expires, finish),
                             deadline=self.deadlines[key] if finish else None)
        if result and request.action == "suspend" and not finish:
            for old in tuple(self.deadlines):
                if old[0] == request.organization:
                    self.deadlines.pop(old)
                    self.bindings.pop(old)
                    self.termination_requested.discard(old)
            self.bindings[key] = digest
            self.deadlines[key] = start + 15
        elif result:
            self.deadlines.pop(key, None)
            self.bindings.pop(key, None)
            self.termination_requested.discard(key)
        return result

    def drain(self, request, operator, reviewer, reap):
        key = request.organization, request.request_id
        deadline = self.deadlines.get(key, 0)
        if not check_pair(request, operator, reviewer, **self.keys):
            return False
        if sha256((operator + ":" + reviewer).encode("ascii")).digest() != self.bindings.get(key):
            return False
        # A private observer may have lost its process or be blocked on IPC.
        # Only this worker may finalize. No callback receives platform credentials.
        from threading import Event, Thread
        while (now := monotonic()) < deadline:
            terminate = key not in self.termination_requested and now >= deadline - 5
            if terminate:
                self.termination_requested.add(key)
            done = Event()
            succeeded = []
            def observe():
                try:
                    if monotonic() < deadline:
                        reap(request.organization, terminate=terminate, deadline=deadline)
                        succeeded.append(True)
                except Exception:
                    pass  # The durable admission remains fenced.
                finally:
                    done.set()
            Thread(target=observe, daemon=True).start()
            if not done.wait(max(0,deadline-monotonic())) or not succeeded:
                return False
            try:
                if self.change(request, operator, reviewer, finish=True):
                    return True
            except TimeoutError:
                return False
            sleep(max(0, min(.05, deadline-monotonic())))
        return False
