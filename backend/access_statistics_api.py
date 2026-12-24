"""Typed aggregate contracts for the administrator access statistics read."""

import re
from datetime import date
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from .facility_management_api import TimeZone
from .history_api import Method
from .user_management_api import Identifier, UserRequest


def _calendar_date(value: str) -> date:
    if not isinstance(value, str) or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value) is None:
        raise ValueError("Expected a calendar date")
    return date.fromisoformat(value)


CalendarDate = Annotated[date, BeforeValidator(_calendar_date)]
Count = Annotated[int, Field(strict=True, ge=0, lt=2**63)]


class StatisticsModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


class StatisticsScope(StatisticsModel):
    from_date: CalendarDate
    to_date: CalendarDate
    time_zone: TimeZone = "UTC"
    access_point_id: Identifier | None = None
    authentication_method: Method | None = None
    breakdown: Literal["none", "access_point", "authentication_method"] = "none"

    @model_validator(mode="after")
    def check_range(self):
        if not 1 <= (self.to_date - self.from_date).days <= 31:
            raise ValueError("Invalid statistics date range")
        return self


class AccessStatisticsRequest(StatisticsScope, UserRequest):
    pass


class Counts(StatisticsModel):
    total: Count
    granted: Count
    denied: Count

    @model_validator(mode="after")
    def check_total(self):
        if self.total != self.granted + self.denied:
            raise ValueError("Inconsistent authorization counts")
        return self


class DailyCounts(Counts):
    date: CalendarDate


class PointCounts(Counts):
    access_point_id: Identifier


class MethodCounts(Counts):
    authentication_method: Method


class PointBreakdown(StatisticsModel):
    kind: Literal["access_point"]
    items: list[PointCounts] = Field(max_length=20)
    other: Counts


class MethodBreakdown(StatisticsModel):
    kind: Literal["authentication_method"]
    items: list[MethodCounts] = Field(min_length=4, max_length=4)


Breakdown = Annotated[PointBreakdown | MethodBreakdown, Field(discriminator="kind")]


class AccessStatisticsResponse(StatisticsModel):
    scope: StatisticsScope
    totals: Counts
    daily: list[DailyCounts] = Field(min_length=1, max_length=31)
    breakdown: Breakdown | None
