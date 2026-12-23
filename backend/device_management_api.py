"""Typed contracts for isolated device lifecycle and enrollment."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from .user_management_api import Correlation, Cursor, Identifier, TenantRequest

DeviceType = Literal["TERMINAL", "CAMERA", "GATE_CONTROLLER", "OBSTACLE_SENSOR", "PASSAGE_SENSOR"]
Lifecycle = Literal["PENDING", "ENROLLED", "RETIRED"]
DeviceStatus = Literal["UNKNOWN", "ONLINE", "OFFLINE", "FAULT"]
Fingerprint = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
EnrollmentSecret = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]
Name = Annotated[str, StringConstraints(min_length=1, max_length=100)]
Firmware = Annotated[str, StringConstraints(min_length=1, max_length=50)]


class DeviceRequest(TenantRequest):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class DeviceKey(DeviceRequest):
    device_id: Identifier


class DeviceList(DeviceRequest):
    after: Cursor = 0
    access_point_id: Identifier | None = None
    device_type: DeviceType | None = None
    lifecycle: Lifecycle | None = None


class DeviceMetadata(BaseModel):
    name: Name
    serial_number: Name | None
    firmware_version: Firmware | None

    @field_validator("name", "serial_number", "firmware_version")
    @classmethod
    def validate_text(cls, value):
        if value is not None and (not value.strip() or not value.isprintable()):
            raise ValueError("Device metadata must be printable")
        return value


class DeviceRegistration(DeviceRequest, DeviceMetadata):
    request_id: Correlation
    access_point_id: Identifier
    device_type: DeviceType
    serial_number: Name | None = None
    firmware_version: Firmware | None = None


class DeviceTransition(DeviceKey):
    request_id: Correlation
    expected_revision: Identifier


class DeviceUpdate(DeviceTransition, DeviceMetadata):
    pass


class DeviceAuthorization(DeviceTransition):
    fingerprint: Fingerprint


class DeviceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class DeviceIdentity(DeviceResponse):
    organization_id: Identifier
    device_id: Identifier
    access_point_id: Identifier
    device_type: DeviceType


class DeviceRecord(DeviceResponse, DeviceMetadata):
    device_id: Identifier
    access_point_id: Identifier
    device_type: DeviceType
    status: DeviceStatus
    lifecycle: Lifecycle
    facility_active: bool
    registered_at: datetime
    revoked_at: datetime | None
    revision: Identifier


class DevicePage(DeviceResponse):
    items: list[DeviceRecord] = Field(max_length=50)
    next_after: Identifier | None


class EnrollmentAuthorization(DeviceResponse):
    enrollment_secret: EnrollmentSecret
    expires_at: datetime
    revision: Identifier


class DeviceIdentityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class DeviceEnrollmentRequest(DeviceIdentityRequest):
    enrollment_secret: EnrollmentSecret


DEVICE_ROUTES = (
    ("register", DeviceRegistration, DeviceRecord, 201),
    ("list", DeviceList, DevicePage, 200),
    ("get", DeviceKey, DeviceRecord, 200),
    ("update", DeviceUpdate, DeviceRecord, 200),
    ("authorize-enrollment", DeviceAuthorization, EnrollmentAuthorization, 201),
    ("retire", DeviceTransition, DeviceRecord, 200),
)
