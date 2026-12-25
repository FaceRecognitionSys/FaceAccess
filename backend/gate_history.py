"""Bounded gate history contracts and private worker."""

from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .activation_crypto import VerificationUnavailable
from .user_management_api import Correlation, Identifier, Revision, UserRequest


CommandSource = Literal["AUTOMATIC", "MANUAL"]
CommandType = Literal["OPEN", "CLOSE", "STOP"]
CommandStatus = Literal["PENDING", "ACKNOWLEDGED", "COMPLETED", "FAILED", "CANCELLED", "EXPIRED"]
EventType = Literal["GATE_OPENED", "GATE_CLOSED", "GATE_STOPPED", "OBSTACLE_DETECTED", "PASSAGE_DETECTED",
                    "GATE_FAULT", "DEVICE_OFFLINE", "DEVICE_ONLINE", "EMERGENCY_EGRESS"]
Severity = Literal["INFO", "WARNING", "CRITICAL"]
Provenance = Literal["SIMULATED", "UNSPECIFIED"]


class GateHistoryQuery(UserRequest):
    from_at: Revision
    to_at: Revision
    cursor: Correlation | None = None
    access_point_id: Identifier | None = None
    device_id: Identifier | None = None

    @model_validator(mode="after")
    def check_window(self):
        if self.from_at.utcoffset() != timedelta(0) or self.to_at.utcoffset() != timedelta(0):
            raise ValueError("Expected UTC history dates")
        if not timedelta(0) < self.to_at - self.from_at <= timedelta(days=31):
            raise ValueError("Invalid gate history interval")
        return self


class CommandHistoryQuery(GateHistoryQuery):
    source: CommandSource | None = None
    command_type: CommandType | None = None
    status: CommandStatus | None = None


class EventHistoryQuery(GateHistoryQuery):
    event_type: EventType | None = None
    severity: Severity | None = None


class GateHistoryRecord(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    access_point_id: Identifier
    device_id: Identifier | None
    provenance: Provenance


class CommandHistoryRecord(GateHistoryRecord):
    gate_command_id: Identifier
    command_id: UUID = Field(strict=False)
    device_id: Identifier
    command_type: CommandType
    source: CommandSource
    status: CommandStatus
    requested_at: Revision
    expires_at: Revision
    acknowledged_at: Revision | None
    completed_at: Revision | None


class EventHistoryRecord(GateHistoryRecord):
    gate_event_id: Identifier
    event_id: UUID = Field(strict=False)
    gate_command_id: Identifier | None
    event_type: EventType
    severity: Severity
    occurred_at: Revision
    recorded_at: Revision


class GateHistoryPage(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    next_cursor: Correlation | None


class CommandHistoryPage(GateHistoryPage):
    items: list[CommandHistoryRecord] = Field(max_length=50)


class EventHistoryPage(GateHistoryPage):
    items: list[EventHistoryRecord] = Field(max_length=50)


GATE_HISTORY_ROUTES = (
    ("commands", CommandHistoryQuery, CommandHistoryPage),
    ("events", EventHistoryQuery, EventHistoryPage),
)


class GateHistoryWorker:
    _routines = {
        "commands": ("admin_gate_command_history", ("source", "command_type", "status")),
        "events": ("admin_gate_event_history", ("event_type", "severity")),
    }

    def __init__(self, db, admission, source):
        self.db, self.admission, self.source = db, admission, source

    def __call__(self, operation, *, org, sid, actor, expires, from_at, to_at, cursor, access_point_id, device_id, **filters):
        if operation not in self._routines:
            raise VerificationUnavailable("Gate history operation denied")
        with self.admission.reserve("gate_history", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            routine, names = self._routines[operation]
            return self.db.call(routine, org, sid, actor, expires, datetime.fromisoformat(from_at), datetime.fromisoformat(to_at),
                                UUID(cursor) if cursor is not None else None, access_point_id, device_id,
                                *(filters[name] for name in names))
