"""Typed administrator contracts for zone permissions."""

import re
from datetime import time
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from .user_management_api import Correlation, Cursor, Identifier, Revision, TenantRequest

PermissionStatus = Literal["ACTIVE", "SUSPENDED", "REVOKED"]
PermissionPeriod = Literal["SCHEDULED", "CURRENT", "EXPIRED", "SUSPENDED", "REVOKED"]
_WALL_TIME = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9](?::[0-5][0-9](?:\.[0-9]{1,6})?)?")


def _wall_time(value):
    if not isinstance(value, str) or _WALL_TIME.fullmatch(value) is None:
        raise ValueError("Expected a local wall-clock time")
    return time.fromisoformat(value)


WallTime = Annotated[time, BeforeValidator(_wall_time)]


class PermissionRequest(TenantRequest):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class PermissionKey(PermissionRequest):
    permission_id: Identifier


class PermissionList(PermissionRequest):
    after: Cursor = 0
    zone_id: Identifier | None = None
    user_id: Identifier | None = None
    plan_id: Identifier | None = None
    status: PermissionStatus | None = None
    period_state: PermissionPeriod | None = None

    @model_validator(mode="after")
    def validate_scope(self):
        if self.user_id is not None and self.plan_id is not None:
            raise ValueError("Select at most one subject filter")
        return self


class Validity(BaseModel):
    start_at: Revision | None
    end_at: Revision | None
    start_time: WallTime | None
    end_time: WallTime | None

    @model_validator(mode="after")
    def validate_bounds(self):
        if self.start_at is not None and self.end_at is not None and self.end_at <= self.start_at:
            raise ValueError("End must follow start")
        if (self.start_time is None) != (self.end_time is None) or self.start_time is not None and self.start_time == self.end_time:
            raise ValueError("Daily bounds must be paired and distinct")
        return self


class PermissionCreate(PermissionRequest, Validity):
    request_id: Correlation
    zone_id: Identifier
    user_id: Identifier | None = None
    plan_id: Identifier | None = None

    @model_validator(mode="after")
    def validate_subject(self):
        if (self.user_id is None) == (self.plan_id is None):
            raise ValueError("Select exactly one subject")
        return self


class PermissionTransition(PermissionKey):
    request_id: Correlation
    expected_updated_at: Revision


class PermissionUpdate(PermissionTransition, Validity):
    pass


class PermissionRecord(Validity):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    permission_id: Identifier
    user_id: Identifier | None
    plan_id: Identifier | None
    zone_id: Identifier
    status: PermissionStatus
    period_state: PermissionPeriod
    time_zone: str
    granted_by: Identifier | None
    created_at: Revision
    updated_at: Revision


class PermissionPage(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    items: list[PermissionRecord] = Field(max_length=50)
    next_after: Identifier | None


PERMISSION_ROUTES = (
    ("create", PermissionCreate, PermissionRecord, 201),
    ("list", PermissionList, PermissionPage, 200),
    ("get", PermissionKey, PermissionRecord, 200),
    ("update", PermissionUpdate, PermissionRecord, 200),
    ("suspend", PermissionTransition, PermissionRecord, 200),
    ("revoke", PermissionTransition, PermissionRecord, 200),
)
