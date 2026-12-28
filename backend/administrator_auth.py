"""Administrator login HTTPS surface for isolated development."""

from threading import Lock
from typing import Annotated
from uuid import UUID

import hmac
import json
import secrets

import jwt

from .lifecycle_authority import revision
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from .activation_browser import _denied, protected_auth_app
from .activation_crypto import VerificationUnavailable
from .access_statistics_api import AccessStatisticsRequest, AccessStatisticsResponse
from .facility_management_api import FACILITY_ROUTES, ProfileUpdate, Profile, TenantRequest
from .permission_management_api import PERMISSION_ROUTES
from .device_management_api import DEVICE_ROUTES
from .biometric_management_api import BIO_ADMIN_ROUTES
from .history_api import HISTORY_ROUTES
from .gate_history import GATE_HISTORY_ROUTES
from .manual_gate import ManualGateRecord, ManualGateRequest
from .subscription_management_api import SUBSCRIPTION_ROUTES
from .user_management_api import Identifier, TenantRequest, USER_ROUTES

_COOKIE = "__Host-fa-admin-refresh"
_ISSUER = "faceaccess-admin"
_AUDIENCE = "faceaccess-admin-api"
_TOKEN_TYPE = "faceaccess-admin+jwt"


class LoginRequest(TenantRequest):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=128, repr=False)
    code: str = Field(pattern=r"^[0-9]{6}$", repr=False)


class RoleListRequest(TenantRequest):
    after: int = Field(default=0, strict=True, ge=0, lt=2**63)


class RoleUserRequest(TenantRequest):
    user_id: Identifier


class RoleSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: str = Field(min_length=1, max_length=50)
    description: str | None = Field(max_length=255)
    capabilities: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(max_length=13)


class RoleMutation(TenantRequest):
    request_id: UUID


class RoleCreateRequest(RoleMutation):
    proposed: RoleSpec


class RoleDeleteRequest(RoleMutation):
    role_id: Identifier
    expected: RoleSpec


class RoleUpdateRequest(RoleDeleteRequest):
    proposed: RoleSpec


class RoleAssignRequest(RoleMutation):
    user_id: Identifier
    expected_role_id: Identifier
    role_id: Identifier


class AdminTokens:
    audience = _AUDIENCE
    token_type = _TOKEN_TYPE

    def __init__(self, key: Ed25519PrivateKey):
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Dedicated Ed25519 signing key required")
        self._key = key
        self._public_key = key.public_key()

    def issue(self, session):
        claims = {
            "iss": _ISSUER, "aud": self.audience, "sub": str(session["user"]),
            "sid": str(session["sid"]), "org": session["org"], "iat": session["iat"], "exp": session["exp"],
        }
        epoch = revision(session["org"])
        if epoch is not None:
            claims["epoch"] = epoch
        if not 0 < claims["exp"] - claims["iat"] <= 300:
            raise VerificationUnavailable("Invalid administrator token lifetime")
        return jwt.encode(claims, self._key, algorithm="EdDSA", headers={"typ": self.token_type})

    def validate(self, authorization: str, organization: int, *, include_expiry=False):
        if not authorization.startswith("Bearer ") or len(authorization) > 2048:
            return None
        try:
            decoded = jwt.decode_complete(
                authorization[7:], self._public_key, algorithms=["EdDSA"], issuer=_ISSUER,
                audience=self.audience, options={"require": ["iss", "aud", "sub", "sid", "org", "iat", "exp"],
                                             "strict_aud": True},
            )
            claims = decoded["payload"]
            header = decoded["header"]
            if (header != {"alg": "EdDSA", "typ": self.token_type}
                or claims.get("epoch") != revision(organization)
                or type(claims["org"]) is not int or claims["org"] != organization
                or any(type(claims[k]) is not int for k in ("iat", "exp"))
                or not 0 < claims["exp"] - claims["iat"] <= 300):
                return None
            sid, user = int(claims["sid"]), int(claims["sub"])
            if not (0 < sid < 2**63 and 0 < user < 2**63
                    and claims["sid"] == str(sid) and claims["sub"] == str(user)):
                return None
            return (sid, user, claims["exp"]) if include_expiry else (sid, user)
        except (jwt.InvalidTokenError, TypeError, ValueError, PermissionError):
            return None


def _cookie(response, token, age):
    response.set_cookie(_COOKIE, token, max_age=age, path="/", secure=True, httponly=True, samesite="strict")


def create_administrator_app(origin, password, mfa, sessions, signing_key, *,
                             administration=None, user_management=None, facility_management=None, subscription_management=None,
                             permission_management=None, device_management=None, biometric_management=None, history=None,
                             access_statistics=None, manual_gate=None, gate_history=None, notification_history=None,
                             enable_operator=False):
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

    def role_action(request, data, operation):
        binding = tokens.validate(request.headers.get("authorization", ""), data.organization, include_expiry=True)
        if binding is None:
            return _denied()
        sid, user, expires = binding
        parameters = {"org": data.organization, "sid": sid, "user": user, "expires": expires}
        if operation == "list":
            parameters["after"] = data.after
        elif operation == "user":
            parameters["target"] = data.user_id
        else:
            parameters["request_id"] = str(data.request_id)
            if operation == "assign":
                parameters.update(target=data.user_id, expected=data.expected_role_id, proposed=data.role_id)
            else:
                if operation != "create":
                    parameters.update(target=data.role_id, expected=data.expected.model_dump())
                if operation != "delete":
                    parameters["proposed"] = data.proposed.model_dump()
        result = administration.call(operation, **parameters)
        return JSONResponse(result) if result is not None else _denied()

    async def dispatch(request, model, action, *, max_body=2048, invalid_body=403):
        if request.client.host != "127.0.0.1":
            return _denied()
        try:
            body = bytearray()
            async for part in request.stream():
                if len(body) + len(part) > max_body:
                    return _denied(413)
                body.extend(part)
            try:
                data = model.model_validate_json(body)
            except ValueError:
                return _denied(invalid_body)
            return await run_in_threadpool(action, request, data)
        except ValueError:
            return _denied()
        except Exception:
            return _denied(503)

    if enable_operator:
        from .operator_access import mount_operator

        mount_operator(app, dispatch, password, mfa, sessions, history, signing_key, login_in_progress)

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

    if administration is not None:
        @app.post("/admin/roles/list")
        async def role_list(request: Request):
            return await dispatch(request, RoleListRequest, lambda r, d: role_action(r, d, "list"))

        @app.post("/admin/roles/user")
        async def role_user(request: Request):
            return await dispatch(request, RoleUserRequest, lambda r, d: role_action(r, d, "user"))

        @app.post("/admin/roles/create")
        async def role_create(request: Request):
            return await dispatch(request, RoleCreateRequest, lambda r, d: role_action(r, d, "create"), max_body=8192)

        @app.post("/admin/roles/update")
        async def role_update(request: Request):
            return await dispatch(request, RoleUpdateRequest, lambda r, d: role_action(r, d, "update"), max_body=8192)

        @app.post("/admin/roles/delete")
        async def role_delete(request: Request):
            return await dispatch(request, RoleDeleteRequest, lambda r, d: role_action(r, d, "delete"), max_body=8192)

        @app.post("/admin/roles/assign")
        async def role_assign(request: Request):
            return await dispatch(request, RoleAssignRequest, lambda r, d: role_action(r, d, "assign"))

    cursor_key = secrets.token_bytes(32)

    def service_route(client, operation, request_model, response_model, status, *, max_body=8192):
        def action(request, data):
            headers = request.headers.getlist("authorization")
            binding = tokens.validate(headers[0], data.organization, include_expiry=True) if len(headers) == 1 else None
            if binding is None:
                return _denied()
            sid, actor, expires = binding
            fields = data.model_dump(mode="json", exclude={"organization"})
            access_history = operation == "access" and client is history

            def stamp(cursor):
                scope = [data.organization, sid, actor, {k:v for k,v in fields.items() if k != "cursor"}, cursor]
                return hmac.digest(cursor_key, json.dumps(scope,sort_keys=True).encode(), "sha256").hex()

            if access_history and fields["cursor"]:
                signature = fields["cursor"].pop("binding")
                if not hmac.compare_digest(signature, stamp(fields["cursor"])):
                    return _denied()
            result = client.call(operation, org=data.organization, sid=sid, actor=actor, expires=expires, **fields)
            if result is None:
                return _denied()
            if result == {"admitted": False}:
                return _denied(429)
            try:
                response = response_model.model_validate(result)
            except ValueError:
                return _denied(503)
            if status == 204:
                return Response(status_code=204)
            payload = response.model_dump(mode="json")
            if access_history and payload["next_cursor"]:
                payload["next_cursor"]["binding"] = stamp(payload["next_cursor"])
            return JSONResponse(payload, status_code=status)

        async def endpoint(request: Request):
            return await dispatch(request, request_model, action, max_body=max_body, invalid_body=422)

        return endpoint

    if user_management is not None:
        for operation, request_model, response_model, status in USER_ROUTES:
            app.add_api_route("/admin/users/" + operation,
                              service_route(user_management, operation, request_model, response_model, status),
                              methods=["POST"], name="admin_user_" + operation.replace("/", "_"))
    if facility_management is not None:
        for verb, model in (("get", TenantRequest), ("update", ProfileUpdate)):
            app.add_api_route("/admin/organization/"+verb,
                              service_route(facility_management, "organization:"+verb, model, Profile, 200),
                              methods=["POST"])
        for path, operation, request_model, response_model, status in FACILITY_ROUTES:
            app.add_api_route("/admin/facilities/" + path,
                              service_route(facility_management, operation, request_model, response_model, status),
                              methods=["POST"], name="admin_facility_" + operation.replace(":", "_"))
    if subscription_management is not None:
        for path, operation, request_model, response_model, status in SUBSCRIPTION_ROUTES:
            app.add_api_route("/admin/" + path,
                              service_route(subscription_management, operation, request_model, response_model, status),
                              methods=["POST"], name="admin_entitlement_" + operation.replace(":", "_"))
    if permission_management is not None:
        for operation, request_model, response_model, status in PERMISSION_ROUTES:
            app.add_api_route("/admin/access-permissions/" + operation,
                              service_route(permission_management, operation, request_model, response_model, status),
                              methods=["POST"], name="admin_permission_" + operation)

    if device_management is not None:
        for operation, request_model, response_model, status in DEVICE_ROUTES:
            app.add_api_route("/admin/devices/" + operation,
                              service_route(device_management, operation, request_model, response_model, status),
                              methods=["POST"], name="admin_device_" + operation)

    if biometric_management is not None:
        for path, request_model, response_model, status in BIO_ADMIN_ROUTES:
            app.add_api_route("/admin/biometrics/" + path,
                              service_route(biometric_management, path, request_model, response_model, status),
                              methods=["POST"], name="admin_biometric_" + path.replace("/", "_"))

    if notification_history is not None:
        from .notification_preferences import HistoryPage, HistoryRequest

        app.add_api_route("/admin/notifications/list",
                          service_route(notification_history, "list", HistoryRequest, HistoryPage, 200, max_body=2048),
                          methods=["POST"], name="admin_notification_history")

    if history is not None:
        for path, operation, request_model, response_model in HISTORY_ROUTES:
            app.add_api_route("/admin/" + path,
                              service_route(history, operation, request_model, response_model, 200, max_body=4096),
                              methods=["POST"], name="admin_history_" + operation)

    if access_statistics is not None:
        app.add_api_route("/admin/access-statistics/summary",
                          service_route(access_statistics, "statistics", AccessStatisticsRequest,
                                        AccessStatisticsResponse, 200, max_body=4096),
                          methods=["POST"], name="admin_access_statistics")

    if manual_gate is not None:
        app.add_api_route("/admin/gate-commands/manual",
                          service_route(manual_gate, "manual_gate", ManualGateRequest, ManualGateRecord, 200, max_body=1024),
                          methods=["POST"], name="admin_manual_gate")

    if gate_history is not None:
        for kind, request_model, response_model in GATE_HISTORY_ROUTES:
            app.add_api_route(f"/admin/gate-history/{kind}/list",
                              service_route(gate_history, kind, request_model, response_model, 200, max_body=4096),
                              methods=["POST"], name=f"admin_gate_history_{kind}")

    return app
