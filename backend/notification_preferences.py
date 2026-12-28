"""Scoped isolated notification preferences, destination challenges and history."""

import base64
import hashlib
import hmac
import time
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Literal
from uuid import UUID, uuid4

from fastapi import Request
from fastapi.responses import JSONResponse
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from .activation_browser import _denied, protected_auth_app
from .activation_crypto import new_token
from .activation_runtime import HISTORY_RESPONSE_LIMIT, PrivateClient, serve
from .administrator_web import create_loopback_web
from .biometric_subject import SubjectProvider, _TOKEN
from .initial_admin_activation import ActivationDatabase
from .lifecycle_authority import revision
from .subject_web import SignIn, SubjectToken
from .user_management_api import Correlation, Cursor, TenantRequest

Channel = Literal["EMAIL", "WHATSAPP"]
Event = Literal["SUBSCRIPTION_EXPIRING", "SUBSCRIPTION_EXPIRED", "SUBSCRIPTION_RENEWED", "ACCESS_GRANTED",
                "ACCESS_DENIED", "SUSPICIOUS_ACCESS", "SPOOFING_DETECTED", "GATE_FAULT"]
Status = Literal["PENDING", "PROCESSING", "RETRY", "SENT", "DELIVERED", "FAILED", "CANCELLED"]


class SubjectInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class DestinationInput(SubjectInput):
    channel: Channel


class ChallengeInput(DestinationInput):
    challenge_id: Correlation
    code: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$", repr=False)


class ChangeInput(DestinationInput):
    request_id: Correlation
    event_type: Event
    expected_revision: Cursor
    enabled: bool
    policy_version: Literal["notifications-isolated-v1"]


class HistoryRequest(TenantRequest):
    after: Correlation | None = None
    channel: Channel | None = None
    status: Status | None = None


class HistoryRow(SubjectInput):
    notification_id: int
    channel: Channel
    event_type: Event
    status: Status
    event_at: str
    created_at: str
    sent_at: str | None
    delivered_at: str | None
    cancelled_at: str | None
    attempt_count: int


class HistoryPage(SubjectInput):
    items: list[HistoryRow] = Field(max_length=50)
    next_cursor: str | None


class NotificationIdentity(SubjectProvider):
    """Isolated subject authentication with only a notification session projection."""

    def __init__(self, accounts, db=None):
        super().__init__(accounts, db)

    def identity(self, operation, *, token=None, account=None, password=None):
        if operation == "authenticate":
            return self.control(operation, account=account, password=password)
        if operation != "resolve" or not isinstance(token, str) or _TOKEN.fullmatch(token) is None:
            return None
        with self.lock:
            session = self.sessions.get(token)
            remaining = session["until"] - time.monotonic() if session else 0
            if remaining <= 0:
                return None
            org, user = session["identity"]
            self.validate_session(session)
            return {"org": org, "user": user, "until": (datetime.now(timezone.utc) + timedelta(seconds=remaining)).isoformat()}


class NotificationPreferences:
    def __init__(self, database, channels):
        self.db = database
        self.channels = {org: frozenset(enabled) for org, enabled in channels.items()}

    def __call__(self, operation, *, org, user, until, channel=None, request_id=None, event_type=None,
                 expected_revision=None, enabled=None, policy_version=None):
        routes = self.channels.get(org, ())
        if operation == "read":
            result = self.db.call("subject_notification_preferences", org, user)
            if result is not None:
                for item in result["items"]:
                    item["channel_enabled"] = item["channel"] in routes
            return result
        if operation == "change" and policy_version == "notifications-isolated-v1" and (not enabled or channel in routes):
            return self.db.call("change_notification_preference", org, user, datetime.fromisoformat(until), UUID(request_id),
                                channel, event_type, expected_revision, enabled)
        return None


class DestinationVerifier:
    """The challenge digest stays in this isolated verifier and dies on restart."""

    def __init__(self, database, custody, inbox, channels):
        self.db, self.custody, self.inbox = database, custody, inbox
        self.channels = {org: frozenset(enabled) for org, enabled in channels.items()}
        self.pending = {}
        self.issued = {}
        self.lock = Lock()

    def __call__(self, operation, *, org, user, until, session, channel, challenge_id=None, code=None):
        now = datetime.now(timezone.utc)
        deadline = min(datetime.fromisoformat(until), now + timedelta(minutes=5))
        if deadline <= now:
            return None
        key = org, user, channel
        with self.lock:
            self.pending = {key: item for key, item in self.pending.items() if now < item[1]}
            self.issued = {key: expires for key, expires in self.issued.items() if now < expires}
            if operation == "issue":
                if channel not in self.channels.get(org, ()) or key in self.issued or len(self.pending) >= 64:
                    return None
                epoch = revision(org)
                if epoch is not None:
                    challenge, secret = str(uuid4()), new_token()
                    self.issued[key] = now + timedelta(seconds=15)
                    digest = self.inbox.call("challenge", org=org, epoch=epoch, user=user, channel=channel,
                                             attempt=challenge, code=secret, until=deadline.isoformat())
                    if digest is None:
                        return None
                    self.db.check_revision(org, epoch)
                    if datetime.now(timezone.utc) >= deadline:
                        return None
                    self.pending[key] = (challenge, deadline, session, hashlib.sha256(secret.encode("ascii")).digest(),
                                         bytes.fromhex(digest), 0)
                    return {"challenge_id": challenge, "expires_at": deadline.isoformat()}
                reading = self.db.call("notification_destination", org, user, channel)
                if reading is None:
                    return None
                envelope = reading["envelope"]
                destination = self.custody.call("open", org=org, user=user, channel=channel, value=envelope)
                challenge, secret = str(uuid4()), new_token()
                self.issued[key] = now + timedelta(seconds=15)
                self.inbox.call("challenge", org=org, channel=channel, destination=destination, challenge_id=challenge, code=secret)
                self.pending[key] = (challenge, deadline, session, hashlib.sha256(secret.encode("ascii")).digest(),
                                     hashlib.sha256(base64.b64decode(envelope, validate=True)).digest(), 0)
                return {"challenge_id": challenge, "expires_at": deadline.isoformat()}
            previous = self.pending.get(key)
            if operation != "confirm" or previous is None or previous[0] != challenge_id or previous[2] != session:
                return None
            if not hmac.compare_digest(previous[3], hashlib.sha256(code.encode("ascii")).digest()):
                if previous[5] >= 4:
                    del self.pending[key]
                else:
                    self.pending[key] = (*previous[:5], previous[5] + 1)
                return None
            del self.pending[key]
            return self.db.call("verify_notification_destination", org, user, min(deadline, previous[1]),
                                UUID(challenge_id), channel, previous[4])


def run_notification_identity(connection, accounts, db_options=None):
    if db_options is None:
        serve(connection, NotificationIdentity(accounts).identity)
        return
    with ConnectionPool(kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1) as pool:
        database = ActivationDatabase(pool.connection, "notify_preferences", scalar=True)
        serve(connection, NotificationIdentity(accounts, database).identity)


def run_notification_service(connection, db_options, authority, *, channels=None, custody=None, inbox=None):
    with ConnectionPool(kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1,
                        open=True, check=ConnectionPool.check_connection) as pool:
        db = ActivationDatabase(pool.connection, authority, scalar=True)
        if authority == "notify_preferences":
            worker = NotificationPreferences(db, channels)
        elif authority == "notify_verify":
            if channels and any(revision(o) is not None for o in channels) and custody is not None:
                raise PermissionError("Verification custody belongs to the transport gateway")
            worker = DestinationVerifier(db, PrivateClient(custody) if custody else None, PrivateClient(inbox), channels)
        elif authority == "notify_history":
            def worker(operation, *, org, sid, actor, expires, after, channel, status):
                if operation != "list":
                    return None
                return db.call("admin_notification_history", org, sid, actor, expires, UUID(after) if after else None, channel, status)
        else:
            raise ValueError("Invalid notification authority")
        serve(connection, worker, response_limit=HISTORY_RESPONSE_LIMIT)


def create_notification_subject_web(origin, build, *, identity, preferences, verifier):
    app = create_loopback_web(origin, build, "notifications.html")
    api = protected_auth_app(origin)

    def route(operation, model, authority):
        async def endpoint(request: Request):
            body = bytearray()
            try:
                async for part in request.stream():
                    if len(body) + len(part) > 2048:
                        return _denied(413)
                    body.extend(part)
                fields = model.model_validate_json(bytes(body)).model_dump(mode="json")
            except ValidationError:
                return _denied(422)
            finally:
                body.clear()
            headers = request.headers.getlist("authorization")
            if operation == "authenticate":
                if headers:
                    return _denied()
                def invoke():
                    result = identity.call(operation, **fields)
                    return SubjectToken.model_validate(result).model_dump() if result else None
            else:
                if len(headers) != 1 or not headers[0].startswith("Bearer ") or _TOKEN.fullmatch(headers[0][7:]) is None:
                    return _denied()
                token = headers[0][7:]
                def invoke():
                    binding = identity.call("resolve", token=token)
                    if binding is None:
                        return None
                    if authority is verifier:
                        binding["session"] = hashlib.sha256(token.encode("ascii")).hexdigest()
                    return authority.call(operation, **binding, **fields)
            try:
                result = await run_in_threadpool(invoke)
                return JSONResponse(result) if result is not None else _denied()
            except Exception:
                return _denied(503)
        return endpoint

    for name, model, authority in (("authenticate", SignIn, identity), ("read", SubjectInput, preferences),
                                   ("change", ChangeInput, preferences), ("issue", DestinationInput, verifier),
                                   ("confirm", ChallengeInput, verifier)):
        api.add_api_route("/notifications/" + name, route(name, model, authority), methods=["POST"], name=name)
    app.mount("/", api)
    return app
