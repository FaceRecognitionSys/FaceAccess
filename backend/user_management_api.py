"""Typed contracts for the isolated tenant user management routes."""

import re
from datetime import datetime
from typing import Annotated, Literal
from unicodedata import category
from uuid import UUID

from pydantic import AfterValidator, AwareDatetime, BaseModel, BeforeValidator, ConfigDict, Field, model_validator

Identifier = Annotated[int, Field(strict=True, gt=0, lt=2**63)]
Cursor = Annotated[int, Field(strict=True, ge=0, lt=2**63)]
Channel = Literal["EMAIL", "WHATSAPP"]
_REVISION = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_LOCAL_PART = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
_DOMAIN_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _text(value: str) -> str:
    if any(category(char) in {"Cc", "Cs"} for char in value) or not value.strip():
        raise ValueError("Invalid text")
    return value.strip(" ")


def _request_id(value: UUID) -> UUID:
    if not value.int:
        raise ValueError("Invalid correlation")
    return value


def _revision(value: str) -> datetime:
    if not isinstance(value, str) or _REVISION.fullmatch(value) is None:
        raise ValueError("Invalid revision")
    value = datetime.fromisoformat(value)
    # Reject offsets that would push the instant outside the Python timestamp range.
    try:
        value.utctimetuple()
    except OverflowError:
        raise ValueError("Invalid revision") from None
    return value


UserText = Annotated[str, Field(min_length=1, max_length=100), AfterValidator(_text)]
Correlation = Annotated[UUID, AfterValidator(_request_id)]
Revision = Annotated[AwareDatetime, BeforeValidator(_revision)]


class TenantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organization: Identifier


class UserRequest(TenantRequest):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class UserTarget(UserRequest):
    user_id: Identifier


class UserList(UserRequest):
    after: Cursor = 0
    active: bool = True
    prefix: UserText | None = None


class UserCreate(UserRequest):
    request_id: Correlation
    role_id: Identifier
    first_name: UserText
    last_name: UserText
    username: UserText


class UserLifecycle(UserTarget):
    request_id: Correlation
    expected_updated_at: Revision


class UserDelete(UserLifecycle):
    expected_active: bool


class UserProfileChange(UserLifecycle):
    first_name: UserText
    last_name: UserText
    username: UserText


class ContactRead(UserTarget):
    request_id: Correlation
    channel: Channel


class ContactWrite(ContactRead):
    expected_updated_at: Revision
    value: str | None = Field(max_length=254, repr=False)

    @model_validator(mode="after")
    def validate_destination(self):
        if self.value is None:
            return self
        if self.channel == "EMAIL":
            local, separator, domain = self.value.strip().rpartition("@")
            labels = domain.split(".")
            if (not separator or len(local) > 64 or _LOCAL_PART.fullmatch(local) is None
                    or len(labels) < 2 or any(_DOMAIN_LABEL.fullmatch(label) is None for label in labels)):
                raise ValueError("Invalid email")
            self.value = local + "@" + domain.lower()
        elif re.fullmatch(r"\+[1-9][0-9]{1,14}", self.value, re.ASCII) is None:
            raise ValueError("Invalid phone")
        return self


class UserResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class UserProfile(UserResponse):
    user_id: Identifier
    role_id: Identifier
    first_name: str
    last_name: str
    username: str
    is_active: bool
    updated_at: Revision
    email_present: bool
    email_verified: bool
    phone_present: bool
    phone_verified: bool


class UserPage(UserResponse):
    users: list[UserProfile] = Field(max_length=50)
    next_after: Identifier | None


class UserDeleted(UserResponse):
    user_id: Identifier
    deleted: Literal[True]
    updated_at: Revision


class ContactState(UserResponse):
    channel: Channel
    present: bool
    verified: bool


# The path suffix is also the fixed private worker operation.
USER_ROUTES = (
    ("create", UserCreate, UserProfile, 201),
    ("list", UserList, UserPage, 200),
    ("get", UserTarget, UserProfile, 200),
    ("profile", UserProfileChange, UserProfile, 200),
    ("suspend", UserLifecycle, UserProfile, 200),
    ("reactivate", UserLifecycle, UserProfile, 200),
    ("delete", UserDelete, UserDeleted, 200),
    ("contact/read", ContactRead, ContactState, 200),
    ("contact/write", ContactWrite, UserProfile, 200),
)
