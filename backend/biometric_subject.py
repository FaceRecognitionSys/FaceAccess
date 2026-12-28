"""Independent local subject provider and protected consent HTTP gateway."""

import hashlib
import re
import time
from collections import deque
from dataclasses import dataclass
from threading import Lock, Thread
from uuid import uuid4

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from psycopg_pool import ConnectionPool
from starlette.concurrency import run_in_threadpool

from .activation_browser import _denied, protected_auth_app
from .activation_crypto import dummy_password_hash, new_token, verify_password
from .activation_runtime import serve
from .biometric_management_api import BIO_SUBJECT_ROUTES, ConsentRecord
from .initial_admin_activation import ActivationDatabase
from .lifecycle_authority import revision

_POLICY_VERSION = "isolated-v1"
_POLICY = ("Face entry is optional. Consent covers enrolled face templates for entry verification for 30 days. "
           "You can withdraw consent through the verified subject flow. Password-based entry is the alternative.")
_TERM_DAYS = 30
_SUBJECT_SESSION_SECONDS = 300
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


@dataclass(frozen=True)
class Confirmation:
    operation: str
    consent_id: int | None
    policy_version: str | None


def _confirmation(operation, consent_id, policy_version):
    if operation not in ("grant", "renew", "withdraw"):
        return None
    if (operation == "grant" and consent_id is not None
            or operation != "grant" and (type(consent_id) is not int or not 0 < consent_id < 2**63)):
        return None
    version = None if operation == "withdraw" else _POLICY_VERSION
    if policy_version != version:
        return None
    return Confirmation(operation, consent_id, version)


class SubjectProvider:
    """Test identities are provisioned independently of the tenant administrator."""

    def __init__(self, accounts, db):
        self.accounts, self.db = dict(accounts), db
        self.sessions = {}
        self.lock = Lock()
        self.attempts = deque()
        self.dummy_verifier = dummy_password_hash()

    intent = staticmethod(_confirmation)

    def presentation(self, intent):
        return {"policy_version": intent.policy_version,
                "policy": _POLICY if intent.policy_version is not None else "Withdraw face-entry consent.",
                "purpose": "FACE_ENTRY", "term_days": _TERM_DAYS if intent.policy_version is not None else None}

    def record_evidence(self, org, user, evidence, intent, session_until):
        digest = hashlib.sha256(_POLICY.encode()).digest() if intent.policy_version is not None else None
        term = _TERM_DAYS if digest is not None else None
        return self.db.call("record_biometric_evidence", org, user, evidence, intent.operation, intent.consent_id,
                            intent.policy_version, digest, term)

    def control(self, operation, *, token=None, account=None, password=None, action=None, consent_id=None,
                policy_version=None, challenge=None, confirmed=False):
        with self.lock:
            now = time.monotonic()
            self.sessions = {key: value for key, value in self.sessions.items() if now < value["until"]}
            if operation == "authenticate":
                return self._authenticate(account, password, now)
            if not isinstance(token, str) or token not in self.sessions:
                return None
            session = self.sessions[token]
            self.validate_session(session)
            intent = self.intent(action, consent_id, policy_version)
            if intent is None:
                return None
            if operation == "view":
                nonce = str(uuid4())
                session["view"] = (nonce, intent)
                return {"challenge": nonce, **self.presentation(intent)}
            if operation != "confirm" or confirmed is not True or session.get("view") != (challenge, intent):
                return None
            del session["view"]
            evidence = uuid4()
            org, user = session["identity"]
            receipt = self.issue_evidence(org, user, evidence, intent, session)
            if receipt is None:
                return None
            # Keep only the most recent confirmation for this short-lived subject session.
            session["evidence"] = (str(evidence), intent)
            return receipt

    def issue_evidence(self, org, user, evidence, intent, session):
        if self.record_evidence(org, user, evidence, intent, session["until"]) == {"recorded": True}:
            return {"evidence_id": str(evidence)}
        return None

    def _authenticate(self, account, password, now):
        while self.attempts and self.attempts[0] <= now-60:
            self.attempts.popleft()
        if (not isinstance(account, str) or not isinstance(password, str)
                or len(self.attempts) >= 30 or len(self.sessions) >= 64):
            return None
        self.attempts.append(now)
        row = self.accounts.get(account)
        verifier = self.dummy_verifier if row is None else row[2]
        if not verify_password(verifier, password, "UTF8_NFC_V1") or row is None:
            return None
        token = new_token()
        session = {"identity": row[:2], "until": now+_SUBJECT_SESSION_SECONDS, "revision": revision(row[0])}
        self.validate_session(session)
        self.sessions[token] = session
        return {"token": token}

    def validate_session(self, session):
        org = session["identity"][0]
        if revision(org) is not None:
            if self.db is None or session.get("revision") != revision(org):
                raise PermissionError("Unbound identity")
            self.db.check_revision(org, session["revision"])

    def resolve(self, operation, *, token, evidence_id, action, consent_id=None, policy_version=None, request_id=None):
        if operation != "resolve" or _TOKEN.fullmatch(token) is None:
            return None
        intent = self.intent(action, consent_id, policy_version)
        with self.lock:
            session = self.sessions.get(token)
            if (intent is None or session is None or time.monotonic() >= session["until"]
                    or session.get("evidence") != (evidence_id, intent)):
                return None
            self.validate_session(session)
            return self.resolve_identity(session, request_id)

    def resolve_identity(self, session, request_id):
        if request_id is None:
            org, user = session["identity"]
            return {"org": org, "user": user}
        return None


def run_subject_provider(browser_channel, control_channel, db_options, accounts, *,
                         provider_type=SubjectProvider, authority="bio_evidence"):
    """The gateway gets resolve only. The isolated provider UI gets the control channel."""
    with ConnectionPool(kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1, open=True,
                        check=ConnectionPool.check_connection) as pool:
        provider = provider_type(accounts, ActivationDatabase(pool.connection, authority, scalar=True))
        control = Thread(target=serve, args=(control_channel, provider.control), daemon=True)
        control.start()
        serve(browser_channel, provider.resolve)


def create_subject_consent_app(origin, provider, consent):
    return create_subject_action_app(origin, provider, consent, "/biometrics/consents/", BIO_SUBJECT_ROUTES, ConsentRecord)


def create_subject_action_app(origin, provider, worker, path, routes, response_model):
    def consume(operation, token, parameters):
        evidence = {name: parameters[name] for name in ("evidence_id", "consent_id", "policy_version") if name in parameters}
        subject = provider.call("resolve", token=token, action=operation, **evidence)
        if subject is None:
            return None
        return worker.call(operation, **subject, **parameters)

    return create_protected_subject_app(origin, path, routes, response_model, consume)


def create_protected_subject_app(origin, path, routes, response_model, consume, *, failure=None):
    app = protected_auth_app(origin)

    def endpoint(operation, model, status):
        async def route(request: Request):
            authorization = request.headers.getlist("authorization")
            if (request.client is None or request.client.host != "127.0.0.1" or len(authorization) != 1
                    or not authorization[0].startswith("Bearer ") or _TOKEN.fullmatch(authorization[0][7:]) is None):
                return _denied()
            body = bytearray()
            try:
                async for part in request.stream():
                    if len(body)+len(part) > 2048:
                        return _denied(413)
                    body.extend(part)
                data = model.model_validate_json(body)
            except ValueError:
                return _denied(422)
            try:
                result = await run_in_threadpool(consume, operation, authorization[0][7:], data.model_dump(mode="json"))
                if result == {"admitted": False}:
                    return _denied(429)
                if result is None:
                    return _denied()
                if failure is not None and "capture" in result:
                    return failure(result)
                if status == 204:
                    return Response(status_code=204) if result == {"changed": True} else _denied(503)
                return JSONResponse(response_model.model_validate(result).model_dump(mode="json"), status_code=status)
            except Exception:
                return _denied(503)
        return route

    for operation, model, status in routes:
        app.add_api_route(path + operation, endpoint(operation, model, status), methods=["POST"], name="subject_" + operation)
    return app
