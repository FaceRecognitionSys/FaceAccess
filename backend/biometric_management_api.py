"""Typed isolated consent and synthetic template contracts."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from .user_management_api import Correlation, Cursor, Identifier, UserTarget

PolicyVersion = Literal["isolated-v1"]
SyntheticFixture = Literal["basis-0", "basis-1"]


class SubjectGrant(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    request_id: Correlation
    evidence_id: Correlation
    policy_version: PolicyVersion


class SubjectRenew(SubjectGrant):
    consent_id: Identifier


class SubjectConsentAction(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    request_id: Correlation
    evidence_id: Correlation
    consent_id: Identifier


class BiometricList(UserTarget):
    after: Cursor = 0


class TemplateEnroll(UserTarget):
    request_id: Correlation
    consent_id: Identifier
    fixture: SyntheticFixture


class TemplateRemove(UserTarget):
    request_id: Correlation
    template_id: Identifier
    expected_revision: Identifier


class BiometricResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class ConsentRecord(BiometricResponse):
    consent_id: Identifier
    user_id: Identifier
    purpose: Literal["FACE_ENTRY"]
    policy_version: str
    granted_at: datetime
    expires_at: datetime | None
    withdrawn_at: datetime | None
    state: Literal["CURRENT", "EXPIRED", "CLOSED"]


class TemplateRecord(BiometricResponse):
    template_id: Identifier
    user_id: Identifier
    consent_id: Identifier
    model_name: str
    model_version: str
    embedding_dimension: Identifier
    revision: Identifier
    registered_at: datetime
    updated_at: datetime
    available: bool


class ConsentPage(BiometricResponse):
    items: Annotated[list[ConsentRecord], Field(max_length=50)]
    next_after: Identifier | None


class TemplatePage(BiometricResponse):
    items: Annotated[list[TemplateRecord], Field(max_length=50)]
    next_after: Identifier | None


class TemplateRemoved(BiometricResponse):
    removed: Literal[True]


BIO_ADMIN_ROUTES = (
    ("consents/list", BiometricList, ConsentPage, 200),
    ("templates/list", BiometricList, TemplatePage, 200),
    ("templates/enroll", TemplateEnroll, TemplateRecord, 201),
    ("templates/remove", TemplateRemove, TemplateRemoved, 204),
)

BIO_SUBJECT_ROUTES = (
    ("grant", SubjectGrant, 201),
    ("renew", SubjectRenew, 201),
    ("withdraw", SubjectConsentAction, 200),
)
