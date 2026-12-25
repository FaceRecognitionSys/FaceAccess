"""Isolated administrator manual commands over the existing protected gateway."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .activation_crypto import VerificationUnavailable
from .user_management_api import Correlation, Identifier, Revision, TenantRequest


_REASONS = {
    "OPEN": {"AUTHORIZED_VISITOR", "SERVICE_ACCESS"},
    "CLOSE": {"SECURE_AREA", "END_OF_SERVICE"},
    "STOP": {"UNEXPECTED_MOVEMENT", "OPERATOR_SAFETY_CHECK"},
}


class ManualGateRequest(TenantRequest):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)

    request_id: Correlation
    access_point_id: Identifier
    command_type: Literal["OPEN", "CLOSE", "STOP"] = Field(validation_alias="operation")
    reason: Literal["AUTHORIZED_VISITOR", "SERVICE_ACCESS", "SECURE_AREA", "END_OF_SERVICE",
                    "UNEXPECTED_MOVEMENT", "OPERATOR_SAFETY_CHECK"]

    @model_validator(mode="after")
    def check_reason(self):
        if self.reason not in _REASONS[self.command_type]:
            raise ValueError("Reason does not match the operation")
        return self


class ManualGateRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    command_id: Correlation
    status: Literal["PENDING", "ACKNOWLEDGED", "COMPLETED", "FAILED", "CANCELLED", "EXPIRED"]
    expires_at: Revision


class ManualGateManagement:
    def __init__(self, database, admission, source):
        self.db, self.admission, self.source = database, admission, source

    def __call__(self, operation, *, org, sid, actor, expires, request_id, access_point_id, command_type, reason):
        if operation != "manual_gate":
            raise VerificationUnavailable("Manual gate operation denied")
        with self.admission.reserve(operation, self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            return self.db.call("admin_manual_gate_command", org, sid, actor, expires, UUID(request_id),
                                access_point_id, command_type, reason)
