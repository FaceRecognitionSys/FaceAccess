"""Dedicated HTTPS activation application for isolated development."""

from collections.abc import Callable
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import FastAPI, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from .activation_handoff import EnrollmentHandoff
from .activation_qr import render_qr as _png
from .initial_admin_activation import MFAActivation, PasswordActivation, PlatformActivation

_COOKIE = "__Host-fa-activation"
_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


class Locator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organization: int = Field(strict=True, gt=0, lt=2**63)
    flow: UUID


class Redeem(Locator):
    challenge: str = Field(max_length=43, repr=False)


class Password(Locator):
    password: str = Field(max_length=128, repr=False)


class Enroll(Password):
    token: str = Field(max_length=43, repr=False)


class Verify(Locator):
    code: str = Field(max_length=6, repr=False)


def _denied(status: int = 403) -> Response:
    return Response('{"status":"denied"}', status, _SECURITY_HEADERS, "application/json")


def _token_cookie(response: Response, token: str, age: int) -> None:
    response.set_cookie(_COOKIE, token, max_age=age, path="/", secure=True, httponly=True, samesite="strict")


def protected_auth_app(origin: str) -> FastAPI:
    parsed = urlsplit(origin)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
        or origin != f"https://{parsed.netloc}"):
        raise ValueError("A dedicated HTTPS origin is required")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.middleware("http")
    async def protect(request: Request, call_next):
        headers = request.headers
        if (
            request.method != "POST" or request.url.scheme != "https" or request.url.query
            or headers.getlist("host") != [parsed.netloc] or headers.getlist("origin") != [origin]
            or headers.getlist("x-faceaccess-activation") != ["1"]
            or headers.getlist("content-type") != ["application/json"]
            or request.client is None
        ):
            return _denied()
        response = await call_next(request)
        response.headers.update(_SECURITY_HEADERS)
        return response

    return app


def create_activation_app(
    origin: str, enrollment: EnrollmentHandoff, platform: PlatformActivation,
    password: PasswordActivation, mfa: MFAActivation,
    report_handoff_failure: Callable[[str, int, UUID], None],
    *, setup_image: Callable[[object, int, UUID, str], bytes | None] | None = None,
) -> FastAPI:
    """Explicit isolated entry point. The normal API does not mount this app."""
    app = protected_auth_app(origin)

    async def dispatch(request: Request, model, operation):
        data = None
        try:
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > 2048:
                    return _denied(413)
                body.extend(chunk)
            data = model.model_validate_json(body)
            return await run_in_threadpool(operation, request, data)
        except ValueError:
            return _denied()
        except Exception:
            if data is not None:
                # Send only the operation and locator to the trusted incident handler.
                # The handler must independently authorize any closure or cleanup.
                try:
                    await run_in_threadpool(report_handoff_failure, operation.__name__, data.organization, data.flow)
                except Exception:
                    pass
            return _denied(503)

    def enrolled(request, data):
        ok = enrollment.enroll(request.client.host, data.organization, data.flow, data.token, data.password)
        return Response(status_code=204) if ok else _denied()

    def handle_response(handle, ceiling):
        if handle is None:
            return _denied()
        age = min(ceiling, int((handle.expires_at - datetime.now(timezone.utc)).total_seconds()))
        if age <= 0:
            return _denied()
        response = Response(status_code=204)
        _token_cookie(response, handle.token, age)
        return response

    def redeemed(request, data):
        return handle_response(platform.redeem_for_browser(
            request.client.host, data.organization, data.flow, data.challenge,
        ), 600)

    def password_verified(request, data):
        return handle_response(password.verify_for_browser(
            request.client.host, data.organization, data.flow, request.cookies.get(_COOKIE, ""), data.password,
        ), 300)

    def factor_setup(request, data):
        arguments = (request.client.host, data.organization, data.flow, request.cookies.get(_COOKIE, ""))
        if setup_image is None:
            pending = mfa.setup(*arguments)
            image = _png(pending.seed_base32) if pending else None
        else:
            image = setup_image(*arguments)
        return Response(image, media_type="image/png") if image else _denied()

    def factor_verified(request, data):
        ok = mfa.verify(request.client.host, data.organization, data.flow, request.cookies.get(_COOKIE, ""), data.code)
        if not ok:
            return _denied()
        response = Response(status_code=204)
        _token_cookie(response, "", 0)
        return response

    @app.post("/activation/enroll")
    async def enroll(request: Request):
        return await dispatch(request, Enroll, enrolled)

    @app.post("/activation/redeem")
    async def redeem(request: Request):
        return await dispatch(request, Redeem, redeemed)

    @app.post("/activation/password")
    async def verify_password(request: Request):
        return await dispatch(request, Password, password_verified)

    @app.post("/activation/totp/setup")
    async def setup(request: Request):
        return await dispatch(request, Locator, factor_setup)

    @app.post("/activation/totp/verify")
    async def confirm(request: Request):
        return await dispatch(request, Verify, factor_verified)

    return app
