"""Strict, read-only administrator history contracts."""

from datetime import timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .user_management_api import Identifier, Revision, UserRequest

AccessResult = Literal["GRANTED", "DENIED"]
Method = Literal["FACE", "PASSWORD", "MANUAL", "NONE"]
ActorType = Literal["USER", "SYSTEM", "DEVICE"]
Outcome = Literal["SUCCESS", "DENIED", "FAILURE"]
AuditAction = Literal[
    "admin_role_assigned",
    "admin_role_created",
    "admin_role_deleted",
    "admin_role_updated",
    "admin_user_create",
    "admin_user_profile",
    "admin_user_suspend",
    "admin_user_reactivate",
    "admin_user_soft_delete",
    "admin_user_contact_read",
    "admin_user_contact_write",
    "admin_facility_create",
    "admin_facility_update",
    "admin_facility_deactivate",
    "admin_entitlement_plan_create",
    "admin_entitlement_plan_update",
    "admin_entitlement_plan_retire",
    "admin_entitlement_term_create",
    "admin_entitlement_term_renew",
    "admin_entitlement_term_suspend",
    "admin_entitlement_term_revoke",
    "admin_permission_create",
    "admin_permission_update",
    "admin_permission_suspend",
    "admin_permission_revoke",
    "admin_device_register",
    "admin_device_update",
    "admin_device_retire",
    "admin_device_authorize-enrollment",
    "bio52_consent_grant",
    "bio52_consent_renew",
    "bio52_consent_withdraw",
    "bio52_template_enroll",
    "bio52_template_remove",
    "admin_access_history_read",
    "admin_audit_history_read",
]
AuditTarget = Literal[
    "role",
    "app_user",
    "location",
    "zone",
    "access_point",
    "access_plan",
    "user_access_plan",
    "permission",
    "device",
    "biometric_consent",
    "face_data",
    "access_log",
    "audit_log",
]


class HistoryCursor(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    occurred_at: Revision
    record_id: Identifier


class AccessCursor(HistoryCursor):
    binding: str = Field(pattern="^[0-9a-f]{64}$")


class HistoryQuery(UserRequest):
    from_at: Revision
    to_at: Revision
    cursor: HistoryCursor | None = None

    @model_validator(mode="after")
    def check_window(self):
        if not timedelta(0) < self.to_at - self.from_at <= timedelta(days=31):
            raise ValueError("Invalid history interval")
        if self.cursor is not None and not self.from_at <= self.cursor.occurred_at < self.to_at:
            raise ValueError("Cursor outside history interval")
        return self


class AccessQuery(HistoryQuery):
    cursor: AccessCursor | None = None
    user_id: Identifier | None = None
    access_point_id: Identifier | None = None
    result: AccessResult | None = None
    authentication_method: Method | None = None


class AuditQuery(HistoryQuery):
    action: AuditAction | None = None
    outcome: Outcome | None = None
    actor_type: ActorType | None = None
    actor_user_id: Identifier | None = None


class HistoryRecord(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    occurred_at: Revision


class AccessRecord(HistoryRecord):
    access_log_id: Identifier
    recorded_at: Revision
    location_time_zone: str = Field(max_length=128)
    user_id: Identifier | None
    anonymized: bool
    access_point_id: Identifier
    device_id: Identifier | None
    result: AccessResult
    reason_code: Literal["EFFECTIVE_PERMISSION", "NO_EFFECTIVE_PERMISSION"] | None
    authentication_method: Method
    liveness_result: Literal["PASSED", "FAILED", "INCONCLUSIVE", "NOT_APPLICABLE"]


class AuditRecord(HistoryRecord):
    audit_log_id: Identifier
    actor_type: ActorType
    actor_user_id: Identifier | None
    action: AuditAction
    target_type: AuditTarget
    outcome: Outcome


class HistoryPage(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    next_cursor: HistoryCursor | None


class AccessPage(HistoryPage):
    items: list[AccessRecord] = Field(max_length=50)


class AuditPage(HistoryPage):
    items: list[AuditRecord] = Field(max_length=50)


HISTORY_ROUTES = (
    ("access-history/list", "access", AccessQuery, AccessPage),
    ("audit-history/list", "audit", AuditQuery, AuditPage),
)
