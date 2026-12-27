"""Explicitly enabled synthetic receptionist surface. No admin cookies or refresh."""
import json
from datetime import timedelta
from time import time

from cryptography.fernet import Fernet, InvalidToken
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .activation_browser import _denied
from .administrator_auth import AdminTokens, LoginRequest
from .history_api import AccessResult, HistoryCursor, HistoryRecord, Method
from .user_management_api import Identifier, Revision, UserRequest


class OperatorTokens(AdminTokens):
    audience = "faceaccess-operator-api"
    token_type = "faceaccess-operator+jwt"


class Query(UserRequest):
    from_at: Revision
    to_at: Revision
    access_point_id: Identifier | None = None
    result: AccessResult | None = None
    cursor: str | None = Field(default=None, min_length=1, max_length=1024)

    @model_validator(mode="after")
    def window(self):
        if not timedelta(0) < self.to_at - self.from_at <= timedelta(hours=24):
            raise ValueError("Invalid window")
        return self


class Decision(HistoryRecord):
    access_point_id: Identifier
    result: AccessResult
    authentication_method: Method


class Page(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    items: list[Decision] = Field(max_length=50)
    next_cursor: HistoryCursor | None


def mount_operator(app, dispatch, password, mfa, sessions, history, signing_key, login_lock):
    if history is None:
        raise ValueError("Operator history worker required")
    tokens = OperatorTokens(signing_key)
    cursors = Fernet(Fernet.generate_key())

    def login(request, data):
        if not login_lock.acquire(False):
            return _denied(429)
        try:
            attempt = password.call("operator_password", org=data.organization, username=data.username, password=data.password)
            if not attempt:
                return _denied()
            session = mfa.call("operator_totp", org=data.organization, attempt=attempt, code=data.code)
            if not session:
                return _denied()
            try:
                token = tokens.issue(session)
            except Exception:
                sessions.call("operator_logout", org=data.organization, sid=session["sid"], user=session["user"])
                return _denied(503)
            return JSONResponse({"access_token": token, "token_type": "Bearer"})
        finally:
            login_lock.release()

    def authenticated(request, data):
        headers = request.headers.getlist("authorization")
        binding = tokens.validate(headers[0], data.organization, include_expiry=True) if len(headers) == 1 else None
        if not binding:
            return _denied()
        sid, actor, expires = binding
        if not isinstance(data, Query):
            ok = sessions.call("operator_logout", org=data.organization, sid=sid, user=actor)
            return Response(status_code=204) if ok is True else _denied()
        fields = data.model_dump(mode="json", exclude={"cursor", "organization"})
        scope = [data.organization, sid, actor, fields]
        cursor = None
        if data.cursor:
            try:
                saved, cursor = json.loads(cursors.decrypt(data.cursor.encode(), ttl=300))
                if saved != scope:
                    return _denied()
            except (InvalidToken, ValueError):
                return _denied()
        page = history.call("operator_history", org=data.organization, sid=sid, actor=actor,
                            expires=expires, cursor=cursor, **fields)
        if page is None or time() >= expires:
            return _denied()
        if page == {"admitted": False}:
            return _denied(429)
        result = Page.model_validate(page).model_dump(mode="json")
        if result["next_cursor"]:
            result["next_cursor"] = cursors.encrypt(json.dumps([scope, result["next_cursor"]]).encode()).decode()
        return JSONResponse(result)

    @app.post("/operator/login")
    async def sign_in(request: Request):
        return await dispatch(request, LoginRequest, login)

    @app.post("/operator/access-history/list")
    async def decisions(request: Request):
        return await dispatch(request, Query, authenticated, invalid_body=422)

    @app.post("/operator/logout")
    async def sign_out(request: Request):
        return await dispatch(request, UserRequest, authenticated)
