"""Typed routes for the isolated administrator facilities API."""

import re
from typing import Annotated, Generic, Literal, TypeVar
from unicodedata import category
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from .user_management_api import Correlation, Cursor, Identifier, Revision, TenantRequest, UserText


def _address(value: str) -> str:
    if not value.strip() or any(category(char) in {"Cc", "Cs"} for char in value):
        raise ValueError("Invalid facility address")
    return value.strip(" ")


def _description(value: str) -> str:
    if any(category(char) in {"Cc", "Cs"} for char in value):
        raise ValueError("Invalid zone description")
    return value.strip(" ")


def _time_zone(value: str) -> str:
    if re.fullmatch(r"UTC|[A-Za-z]+(?:/[A-Za-z0-9_+-]+)+", value) is None or value.startswith(("posix/", "right/", "SystemV/")):
        raise ValueError("Expected an IANA time zone")
    try:
        ZoneInfo(value)
    except ZoneInfoNotFoundError:
        raise ValueError("Unknown IANA time zone") from None
    return value


Address = Annotated[str, Field(min_length=1, max_length=255), AfterValidator(_address)]
Description = Annotated[str, Field(max_length=255), AfterValidator(_description)]
TimeZone = Annotated[str, Field(max_length=100), AfterValidator(_time_zone)]
PointType = Literal["DOOR", "GATE", "TURNSTILE"]
PointStatus = Literal["UNKNOWN", "OPEN", "CLOSED", "OPENING", "CLOSING", "FAULT"]


class FacilityRequest(TenantRequest):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class FacilityList(FacilityRequest):
    after: Cursor = 0
    prefix: UserText | None = None
    effective_active: bool | None = None


class ZoneList(FacilityList):
    location_id: Identifier | None = None


class PointList(FacilityList):
    zone_id: Identifier | None = None


class LocationKey(FacilityRequest):
    location_id: Identifier


class ZoneKey(FacilityRequest):
    zone_id: Identifier


class PointKey(FacilityRequest):
    access_point_id: Identifier


class Mutation(FacilityRequest):
    request_id: Correlation


class Expected(Mutation):
    expected_updated_at: Revision


class LocationCreate(Mutation):
    name: UserText
    address: Address
    time_zone: TimeZone


class ZoneCreate(Mutation, LocationKey):
    name: UserText
    description: Description | None


class PointCreate(Mutation, ZoneKey):
    name: UserText
    type: PointType


class LocationDeactivate(Expected, LocationKey):
    pass


class ZoneDeactivate(Expected, ZoneKey):
    pass


class PointDeactivate(Expected, PointKey):
    pass


class LocationUpdate(LocationDeactivate, LocationCreate):
    pass


class ZoneUpdate(ZoneDeactivate):
    name: UserText
    description: Description | None


class PointUpdate(PointDeactivate):
    name: UserText


class ProfileUpdate(TenantRequest):
    request_id: Correlation
    expected_updated_at: Revision
    name: UserText
    address: Address


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    address: str
    slug: str
    updated_at: Revision


class FacilityRecord(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    name: str
    is_active: bool
    effective_active: bool
    updated_at: Revision


class LocationRecord(FacilityRecord):
    location_id: Identifier
    address: str
    time_zone: str


class ZoneRecord(FacilityRecord):
    zone_id: Identifier
    location_id: Identifier
    description: str | None


class PointRecord(FacilityRecord):
    access_point_id: Identifier
    zone_id: Identifier
    type: PointType
    status: PointStatus


Record = TypeVar("Record", bound=FacilityRecord)


class FacilityPage(BaseModel, Generic[Record]):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    items: list[Record] = Field(max_length=50)
    next_after: Identifier | None


_RESOURCE_ROUTES = (
    ("locations", "location", LocationRecord, LocationCreate, FacilityList, LocationKey, LocationUpdate, LocationDeactivate),
    ("zones", "zone", ZoneRecord, ZoneCreate, ZoneList, ZoneKey, ZoneUpdate, ZoneDeactivate),
    ("access-points", "access_point", PointRecord, PointCreate, PointList, PointKey, PointUpdate, PointDeactivate),
)

FACILITY_ROUTES = tuple(
    (f"{resource}/{operation}", f"{kind}:{operation}", request, response, status)
    for resource, kind, record, create, listing, get, update, deactivate in _RESOURCE_ROUTES
    for operation, request, response, status in (
        ("create", create, record, 201), ("list", listing, FacilityPage[record], 200),
        ("get", get, record, 200), ("update", update, record, 200), ("deactivate", deactivate, record, 200),
    )
)
