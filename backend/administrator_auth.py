"""Administrator login HTTPS surface for isolated development."""

from threading import Lock

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from .activation_browser import _denied, protected_auth_app
from .activation_crypto import VerificationUnavailable

_COOKIE = "__Host-fa-admin-refresh"
_ISSUER = "faceaccess-admin"
_AUDIENCE = "faceaccess-admin-api"
_TOKEN_TYPE = "faceaccess-admin+jwt"


class TenantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organization: int = Field(strict=True, gt=0, lt=2**63)


class LoginRequest(TenantRequest):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=128, repr=False)
    code: str = Field(pattern=r"^[0-9]{6}$", repr=False)


class AdminTokens:
    def __init__(self, key: Ed25519PrivateKey):
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Dedicated Ed25519 signing key required")
        self._key = key
        self._public_key = key.public_key()

    def issue(self, session):
        claims = {
            "iss": _ISSUER, "aud": _AUDIENCE, "sub": str(session["user"]),
            "sid": str(session["sid"]), "org": session["org"], "iat": session["iat"], "exp": session["exp"],
        }
        if not 0 < claims["exp"] - claims["iat"] <= 300:
            raise VerificationUnavailable("Invalid administrator token lifetime")
        return jwt.encode(claims, self._key, algorithm="EdDSA", headers={"typ": _TOKEN_TYPE})

    def validate(self, authorization: str, organization: int):
        if not authorization.startswith("Bearer ") or len(authorization) > 2048:
            return None
        try:
            decoded = jwt.decode_complete(
                authorization[7:], self._public_key, algorithms=["EdDSA"], issuer=_ISSUER,
                audience=_AUDIENCE, options={"require": ["iss", "aud", "sub", "sid", "org", "iat", "exp"],
                                             "strict_aud": True},
            )
            claims = decoded["payload"]
            header = decoded["header"]
            if (header != {"alg": "EdDSA", "typ": _TOKEN_TYPE}
                or type(claims["org"]) is not int or claims["org"] != organization
                or any(type(claims[k]) is not int for k in ("iat", "exp"))
                or not 0 < claims["exp"] - claims["iat"] <= 300):
                return None
            sid, user = int(claims["sid"]), int(claims["sub"])
            if not (0 < sid < 2**63 and 0 < user < 2**63
                    and claims["sid"] == str(sid) and claims["sub"] == str(user)):
                return None
            return sid, user
        except (jwt.InvalidTokenError, TypeError, ValueError):
            return None


def _cookie(response, token, age):
    response.set_cookie(_COOKIE, token, max_age=age, path="/", secure=True, httponly=True, samesite="strict")


def create_administrator_app(origin, password, mfa, sessions, signing_key):
    """Explicit isolated app. Accept browser IPC clients, never the proof channel."""
    app = protected_auth_app(origin)
    tokens = AdminTokens(signing_key)
    # Keep the peer proof slot aligned with this single isolated gateway request.
    login_in_progress = Lock()

    def token_response(org, result):
        if result is None:
            return _denied()
        refresh = result["refresh"]
        try:
            access = tokens.issue(result["session"])
        except Exception:
            sessions.call("logout", org=org, token=refresh)
            return _denied(503)
        response = JSONResponse({"access_token": access, "token_type": "Bearer"})
        _cookie(response, refresh, 900)
        return response

    def login(request, data):
        if not login_in_progress.acquire(blocking=False):
            return _denied(429)
        try:
            attempt = password.call("password", org=data.organization, username=data.username, password=data.password)
            if attempt is None:
                return _denied()
            result = mfa.call("totp", org=data.organization, attempt=attempt, code=data.code)
            return token_response(data.organization, result)
        finally:
            login_in_progress.release()

    def refresh(request, data):
        token = request.cookies.get(_COOKIE)
        if token is None:
            return _denied()
        return token_response(data.organization, sessions.call("refresh", org=data.organization, token=token))

    def logout(request, data):
        token = request.cookies.get(_COOKIE)
        if token is not None:
            sessions.call("logout", org=data.organization, token=token)
        response = Response(status_code=204)
        _cookie(response, "", 0)
        return response

    def probe(request, data):
        binding = tokens.validate(request.headers.get("authorization", ""), data.organization)
        if binding is None:
            return _denied()
        sid, user = binding
        outcome = sessions.call("probe", org=data.organization, sid=sid, user=user)
        return Response(status_code=204) if outcome == {"allowed": True} else _denied()

    async def dispatch(request, model, action):
        if request.client.host != "127.0.0.1":
            return _denied()
        try:
            body = bytearray()
            async for part in request.stream():
                if len(body) + len(part) > 2048:
                    return _denied(413)
                body.extend(part)
            data = model.model_validate_json(body)
            return await run_in_threadpool(action, request, data)
        except ValueError:
            return _denied()
        except Exception:
            return _denied(503)

    @app.post("/admin/login")
    async def login_route(request: Request):
        return await dispatch(request, LoginRequest, login)

    @app.post("/admin/refresh")
    async def refresh_route(request: Request):
        return await dispatch(request, TenantRequest, refresh)

    @app.post("/admin/logout")
    async def logout_route(request: Request):
        return await dispatch(request, TenantRequest, logout)

    @app.post("/admin/probe")
    async def protected_probe(request: Request):
        return await dispatch(request, TenantRequest, probe)

    return app
