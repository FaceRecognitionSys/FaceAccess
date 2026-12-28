"""Opt-in software simulator adapter for the existing gate command routines."""

from contextlib import contextmanager
from datetime import datetime
from time import monotonic_ns
from typing import Literal
from uuid import UUID, uuid4

import psycopg
from psycopg import sql
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .activation_runtime import serve
from .controller_diagnostics import Observation
from .lifecycle_authority import pin


class GateStart(BaseModel):
    model_config = ConfigDict(extra="forbid")
    command_id: UUID

    @field_validator("command_id")
    @classmethod
    def nonzero(cls, value):
        if not value.int:
            raise ValueError("Invalid command identity")
        return value


class GateStartReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    operation: Literal["OPEN", "CLOSE", "STOP"]
    deadline_ns: int = Field(gt=0, lt=2**63)
    start_id: UUID = Field(strict=False)


class GateFinish(GateStart):
    start_id: UUID
    event_id: UUID
    result: Literal["OPENED", "CLOSED", "STOPPED", "OBSTACLE", "FAULT", "BUSY"]

    @field_validator("start_id", "event_id")
    @classmethod
    def nonzero_correlation(cls, value):
        return cls.nonzero(value)


class GateFinishReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    status: Literal["COMPLETED", "FAILED"]


def _routine(connection, name, arguments):
    pin(connection, arguments[0])
    query = sql.SQL("SELECT faceaccess_api.{}({})").format(
        sql.Identifier(name), sql.SQL(",").join(sql.Placeholder() for _ in arguments))
    return connection.execute(query, arguments).fetchone()[0]


def _audit_writes(connection):
    return connection.execute("""
        SELECT pg_stat_get_xact_tuples_inserted(c.oid)
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'faceaccess' AND c.relname = 'audit_log'
        """).fetchone()[0]


class SoftwareGate:
    """Scoped simulator transactions. Never return a completed or uncertain start as a grant."""

    def __init__(self, connect):
        self._connect = connect

    def __call__(self, operation, *, org, device, fingerprint, certificate_expiry, **values):
        peer = org, device, bytes.fromhex(fingerprint), datetime.fromisoformat(certificate_expiry)
        with self._connect() as connection:
            if operation == "observe":
                event = Observation(UUID(values["event_id"]), values["kind"], values["sampled_ns"])
                return self._observe(connection, peer, event)
            if operation == "start":
                command = UUID(values["command_id"])
                return self._start(connection, peer, command)
            if operation == "finish":
                command = UUID(values["command_id"])
                identifiers = UUID(values["start_id"]), UUID(values["event_id"])
                with connection.transaction():
                    status = _routine(connection, "finish_gate_simulation", (*peer, command, *identifiers, values["result"]))
                return {"status": status} if status in {"COMPLETED", "FAILED"} else None
        return None

    @staticmethod
    def _observe(connection, peer, event):
        # This operation is private IPC. The caller supplies a peer captured by trusted TLS.
        if not event.current(monotonic_ns()):
            return False
        with connection.transaction():
            if not connection.execute("SELECT pg_try_advisory_xact_lock(%s::bigint)", (peer[0],)).fetchone()[0]:
                return None
            if not event.current(monotonic_ns()):
                return False
            return _routine(connection, "record_gate_simulation_observation", (*peer, event.event_id, event.kind))

    @staticmethod
    def _start(connection, peer, command):
        # Existing routines require separate fresh tenant contexts. Hold the session lock
        # only around this request to order revocation across the two transactions.
        if not connection.execute("SELECT pg_try_advisory_lock(%s::bigint)", (peer[0],)).fetchone()[0]:
            return None
        try:
            return SoftwareGate._start_locked(connection, peer, command)
        finally:
            connection.execute("SELECT pg_advisory_unlock(%s::bigint)", (peer[0],))

    @staticmethod
    def _start_locked(connection, peer, command):
        for routine in ("acknowledge_simulated_open", "acknowledge_simulated_manual"):
            with connection.transaction():
                prior_writes = _audit_writes(connection)
                status = _routine(connection, routine, (*peer, command))
                # The acknowledgement routines append a protected receipt on a transition.
                # A repeated status read must not increase the write count.
                changed = status == "ACKNOWLEDGED" and _audit_writes(connection) > prior_writes
            if status is not None:
                break
        if status != "ACKNOWLEDGED" or not changed:
            return None
        start = uuid4()
        before_query_ns = monotonic_ns()
        with connection.transaction():
            receipt = _routine(connection, "start_gate_simulation", (*peer, command, start))
        if receipt is None:
            return None
        remaining = receipt["remaining_us"]
        deadline = before_query_ns + remaining*1000
        if not 0 < remaining <= 2_000_000 or monotonic_ns() >= deadline:
            return None
        return {"operation": receipt["operation"], "start_id": str(start), "deadline_ns": deadline}


def run_software_gate(connection, db_options):
    database = None

    @contextmanager
    def connect():
        nonlocal database
        if database is None or database.closed:
            database = psycopg.connect(**db_options, autocommit=True, options="-c statement_timeout=1500 -c lock_timeout=500")
        try:
            yield database
        except BaseException:
            database.close()
            raise

    try:
        serve(connection, SoftwareGate(connect), request_limit=1024, response_limit=256)
    finally:
        if database is not None:
            database.close()
