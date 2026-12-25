"""Isolated same-origin password terminal with a fixed mutual TLS upstream."""

import json
import ssl
from contextlib import closing
from datetime import datetime, timezone
from http.client import HTTPSConnection
from threading import Lock

from fastapi import Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from .access_decision import AccessDecisionRecord
from .activation_browser import _denied, protected_auth_app
from .administrator_web import create_loopback_web
from .terminal_password import TerminalProofRecord, TerminalVerifyRequest


class IsolatedTerminal:
    def __init__(self, port: int, context: ssl.SSLContext):
        if (type(port) is not int or not 0 < port < 65536 or
                context.minimum_version != ssl.TLSVersion.TLSv1_3 or context.maximum_version != ssl.TLSVersion.TLSv1_3 or
                context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname):
            raise ValueError("A verified local TLS 1.3 device connection is required")
        self.port, self.context, self.slot = port, context, Lock()

    @staticmethod
    def _post(connection, path, payload, model):
        connection.request("POST", path, json.dumps(payload).encode("utf-8"), {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            return (response.status if response.status in (403, 429) else 503), None
        if response.headers.get("Cache-Control") != "no-store":
            return 503, None
        body = response.read(2049)
        if len(body) > 2048:
            return 503, None
        return 200, model.model_validate_json(body)

    def check(self, payload):
        if not self.slot.acquire(blocking=False):
            return 429, None
        try:
            with closing(HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=5)) as connection:
                status, proof = self._post(connection, "/device/password/verify", payload, TerminalProofRecord)
            if status != 200:
                return status, None
            if proof.expires_at <= datetime.now(timezone.utc):
                return 403, None
            with closing(HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=5)) as connection:
                status, decision = self._post(connection, "/device/access/authorize",
                    {"attempt_id": str(proof.attempt_id), "request_id": payload["request_id"]}, AccessDecisionRecord)
            return status, {"result": decision.result} if decision is not None else None
        except Exception:
            return 503, None
        finally:
            self.slot.release()


def create_terminal_web(origin, build, *, terminal_port, device_context):
    app = create_loopback_web(origin, build, "terminal.html")
    protected = protected_auth_app(origin)
    terminal = IsolatedTerminal(terminal_port, device_context)

    @protected.post("/terminal/check")
    async def check(request: Request):
        if request.headers.getlist("authorization"):
            return _denied()
        body = bytearray()
        try:
            async for chunk in request.stream():
                if len(body) + len(chunk) > 2048:
                    return _denied(413)
                body.extend(chunk)
            payload = TerminalVerifyRequest.model_validate_json(bytes(body)).model_dump(mode="json")
        except (ValidationError, ValueError):
            return _denied(422)
        finally:
            body.clear()
        status, decision = await run_in_threadpool(terminal.check, payload)
        return JSONResponse(decision) if decision is not None else _denied(status)

    app.mount("/", protected)
    return app
