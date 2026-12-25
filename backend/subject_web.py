"""Narrow browser composition for independently provisioned isolated subject providers."""

from typing import Literal

from fastapi import Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from starlette.concurrency import run_in_threadpool

from .activation_browser import _denied, protected_auth_app
from .administrator_web import create_loopback_web
from .biometric_subject import _TOKEN, create_subject_consent_app
from .facial_enrollment import create_subject_enrollment_app
from .terminal_password import create_terminal_subject_app
from .user_management_api import Correlation, Identifier


class SubjectInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class SignIn(SubjectInput):
    account: str = Field(min_length=1, max_length=100, repr=False)
    password: str = Field(min_length=1, max_length=128, repr=False)


class Intent(SubjectInput):
    action: Literal["grant", "renew", "withdraw", "enroll", "revoke"]
    consent_id: Identifier | None = None
    policy_version: Literal["isolated-v1"] | None = None


class Confirm(Intent):
    challenge: Correlation
    confirmed: Literal[True]

    @field_validator("confirmed", mode="before")
    @classmethod
    def require_affirmation(cls, value):
        if value is not True:
            raise ValueError("Explicit affirmation required")
        return value


class SubjectToken(SubjectInput):
    token: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$", repr=False)


class Presentation(SubjectInput):
    challenge: Correlation
    purpose: Literal["FACE_ENTRY", "TERMINAL_PASSWORD_ENROLL", "TERMINAL_PASSWORD_REVOKE"]
    policy_version: Literal["isolated-v1"] | None = None
    policy: str | None = Field(default=None, max_length=1024)
    term_days: Literal[30] | None = None
    authorization: str | None = Field(default=None, max_length=255)
    operation: Literal["enroll"] | None = None
    consent_id: Identifier | None = None


class Evidence(SubjectInput):
    evidence_id: Correlation
    request_id: Correlation | None = None


def _control_routes(origin, consent_control, enrollment_control, terminal_control=None):
    app = protected_auth_app(origin)

    def route(client, allowed, operation, model, output):
        async def handler(request: Request):
            if request.client is None or request.client.host != "127.0.0.1":
                return _denied()
            headers = request.headers.getlist("authorization")
            token = None
            if operation != "authenticate":
                if len(headers) != 1 or not headers[0].startswith("Bearer ") or _TOKEN.fullmatch(headers[0][7:]) is None:
                    return _denied()
                token = headers[0][7:]
            elif headers:
                return _denied()
            body = bytearray()
            try:
                async for part in request.stream():
                    if len(body) + len(part) > 2048:
                        return _denied(413)
                    body.extend(part)
                data = model.model_validate_json(bytes(body)).model_dump(mode="json")
            except ValidationError:
                return _denied(422)
            finally:
                body.clear()
            if operation != "authenticate":
                if data["action"] not in allowed:
                    return _denied()
                data["token"] = token
            try:
                result = await run_in_threadpool(client.call, operation, **data)
                if result is None:
                    return _denied()
                return JSONResponse(output.model_validate(result, strict=False).model_dump(mode="json"))
            except Exception:
                return _denied(503)
        return handler

    scopes = (
        ("consent", consent_control, {"grant", "renew", "withdraw"}),
        ("enrollment", enrollment_control, {"enroll"}),
    )
    if terminal_control is not None:
        scopes += (("terminal-password", terminal_control, {"enroll", "revoke"}),)
    for channel, client, allowed in scopes:
        if client is None:
            continue
        for operation, model, output in (
            ("authenticate", SignIn, SubjectToken), ("view", Intent, Presentation), ("confirm", Confirm, Evidence),
        ):
            app.add_api_route(f"/{channel}/{operation}", route(client, allowed, operation, model, output),
                              methods=["POST"], name=f"{channel}_{operation}")
    return app


def create_subject_web(origin, build, *, consent_control=None, consent_provider=None, consent_worker=None,
                       enrollment_control=None, enrollment_worker=None, terminal_control=None, terminal_provider=None,
                       terminal_lifecycle=None):
    """Explicit loopback entry point for the synthetic subject workflow."""
    app = create_loopback_web(origin, build, "subject.html")
    for workflow in ((consent_control,consent_provider,consent_worker),(enrollment_control,enrollment_worker),
                     (terminal_control,terminal_provider,terminal_lifecycle)):
        configured = tuple(client is not None for client in workflow)
        if any(configured) and not all(configured):
            raise ValueError("Each isolated subject workflow needs its independent provider and worker")
    terminal_enabled = terminal_control is not None
    app.mount("/subject", _control_routes(origin, consent_control, enrollment_control, terminal_control))

    @app.get("/subject-configuration.json", include_in_schema=False)
    async def configuration():
        return {"terminal_password": terminal_enabled, "consent": consent_control is not None,
                "enrollment": enrollment_control is not None}

    subjects = protected_auth_app(origin)
    if consent_control is not None:
        subjects.router.routes.extend(create_subject_consent_app(origin, consent_provider, consent_worker).router.routes)
    if enrollment_control is not None:
        subjects.router.routes.extend(create_subject_enrollment_app(origin, enrollment_worker).router.routes)
    if terminal_enabled:
        subjects.router.routes.extend(create_terminal_subject_app(origin, terminal_provider, terminal_lifecycle).router.routes)
    app.mount("/", subjects)
    return app
