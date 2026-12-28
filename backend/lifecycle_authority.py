"""Immutable per-process authority for the isolated 0035 application cohort.

The supervisor supplies a non-secret map only after quiescent cutover. A revision
change requires fresh workers. The database, not this map, decides eligibility.
"""
import json
import os

from psycopg.rows import tuple_row


def _cohort():
    raw = os.environ.get("FACEACCESS_ISOLATED_EPOCHS")
    if raw is None:
        return None
    entries = json.loads(raw)
    if not isinstance(entries, dict) or not entries or any(
        type(n) is not int or not 0 < n < 2**63 or str(int(o)) != o or int(o) <= 0
        for o, n in entries.items()
    ):
        raise ValueError("Invalid isolated cohort")
    return {int(o): n for o, n in entries.items()}


_COHORT = _cohort()


def revision(org):
    if _COHORT is None:
        return None
    if type(org) is not int or org not in _COHORT:
        raise PermissionError("Unbound organization")
    return _COHORT[org]


def pin(connection, org, expected=None):
    epoch = revision(org)
    if expected is not None and expected != epoch:
        raise PermissionError("Stale authority")
    if epoch is None:
        return
    info = connection.info
    if info.dbname != "faceaccess_role_test" or info.host != "127.0.0.1" or info.port == 5432:
        raise PermissionError("Disposable target required")
    with connection.cursor(row_factory=tuple_row) as cursor:
        if cursor.execute("SELECT lifecycle.pin(%s,%s)", (org, epoch)).fetchone() != (epoch,):
            raise PermissionError("Ineligible authority")
