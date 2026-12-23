"""Typed access-plan and subscription contracts for the isolated administrator API."""

from typing import Annotated, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .facility_management_api import Description
from .user_management_api import Correlation, Cursor, Identifier, Revision, TenantRequest, UserText

Days = Annotated[int, Field(gt=0, lt=2**31)]
Money = Annotated[str, Field(pattern=r"^[0-9]{1,8}(\.[0-9]{1,2})?$")]
Currency = Annotated[str, Field(pattern=r"^[A-Z]{3}$")]
TermStatus = Literal["ACTIVE", "SUSPENDED", "REVOKED"]
TermState = Literal["SCHEDULED", "CURRENT", "EXPIRED", "SUSPENDED", "REVOKED"]


class EntitlementRequest(TenantRequest):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class PlanKey(EntitlementRequest):
    plan_id: Identifier


class TermKey(EntitlementRequest):
    user_access_plan_id: Identifier


class PlanList(EntitlementRequest):
    after: Cursor = 0
    prefix: UserText | None = None
    active: bool | None = None


class TermList(EntitlementRequest):
    after: Cursor = 0
    user_id: Identifier | None = None
    plan_id: Identifier | None = None
    derived_state: TermState | None = None


class Mutation(EntitlementRequest):
    request_id: Correlation


class PlanCreate(Mutation):
    name: UserText
    description: Description | None
    duration_days: Days | None
    price: Money | None
    currency_code: Currency | None

    @model_validator(mode="after")
    def check_price_pair(self):
        if (self.price is None) != (self.currency_code is None):
            raise ValueError("Price and currency must be supplied together")
        return self


class PlanRetire(Mutation, PlanKey):
    expected_updated_at: Revision


class PlanUpdate(PlanRetire, PlanCreate):
    pass


class TermCreate(Mutation):
    user_id: Identifier
    plan_id: Identifier
    start_at: Revision | None = None
    end_at: Revision | None = None

    @model_validator(mode="after")
    def check_date_order(self):
        if self.start_at is not None and self.end_at is not None and self.end_at <= self.start_at:
            raise ValueError("End must follow start")
        return self


class TermTransition(Mutation, TermKey):
    expected_updated_at: Revision


class TermRenew(TermTransition):
    end_at: Revision | None = None
    close_open_term: bool = False


class EntitlementRecord(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


class PlanRecord(EntitlementRecord):
    plan_id: Identifier
    name: str
    description: str | None
    duration_days: Days | None
    price: Money | None
    currency_code: str | None
    is_active: bool
    retired_at: Revision | None
    updated_at: Revision


class TermRecord(EntitlementRecord):
    user_access_plan_id: Identifier
    user_id: Identifier
    plan_id: Identifier
    start_at: Revision
    end_at: Revision | None
    status: TermStatus
    derived_state: TermState
    assigned_by: Identifier | None
    assigned_at: Revision
    updated_at: Revision


Record = TypeVar("Record", bound=EntitlementRecord)


class EntitlementPage(EntitlementRecord, Generic[Record]):
    items: list[Record] = Field(max_length=50)
    next_after: Identifier | None


SUBSCRIPTION_ROUTES = (
    ("access-plans/create", "plan:create", PlanCreate, PlanRecord, 201),
    ("access-plans/get", "plan:get", PlanKey, PlanRecord, 200),
    ("access-plans/list", "plan:list", PlanList, EntitlementPage[PlanRecord], 200),
    ("access-plans/update", "plan:update", PlanUpdate, PlanRecord, 200),
    ("access-plans/retire", "plan:retire", PlanRetire, PlanRecord, 200),
    ("subscriptions/create", "term:create", TermCreate, TermRecord, 201),
    ("subscriptions/get", "term:get", TermKey, TermRecord, 200),
    ("subscriptions/list", "term:list", TermList, EntitlementPage[TermRecord], 200),
    ("subscriptions/renew", "term:renew", TermRenew, TermRecord, 201),
    ("subscriptions/suspend", "term:suspend", TermTransition, TermRecord, 200),
    ("subscriptions/revoke", "term:revoke", TermTransition, TermRecord, 200),
)
