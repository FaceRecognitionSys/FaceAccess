"""Narrow HTTPS and control adapters for the isolated worker channels."""

import base64
from dataclasses import asdict
from datetime import datetime
from uuid import UUID

from .activation_browser import create_activation_app
from .activation_crypto import VerificationUnavailable
from .activation_runtime import PrivateClient
from .initial_admin_activation import BrowserHandle

def approval_payload(evidence):
    return {name: str(value) for name, value in asdict(evidence).items()}


def subject_payload(subject):
    return {name: str(value) if isinstance(value, UUID) else value for name, value in asdict(subject).items()}


class EnrollmentGrantChannel:
    """This endpoint belongs to provisioning control, never to the HTTPS gateway."""

    def __init__(self, client: PrivateClient):
        self._client = client

    def install(self, digest, subject):
        self._client.call("install", digest=digest.hex(), subject=subject_payload(subject))

    def discard(self, digest):
        self._client.call("discard", digest=digest.hex())


class _BrowserWorkers:
    def __init__(self, enrollment, platform, password, mfa, source):
        self._enrollment = enrollment
        self._platform = platform
        self._password = password
        self._mfa = mfa
        self._source = source

    def _call(self, client, operation, source, org, flow, **fields):
        if source != self._source:
            raise VerificationUnavailable("Untrusted isolated ingress")
        return client.call(operation, org=org, flow=str(flow), **fields)

    @staticmethod
    def _handle(result):
        if result is None:
            return None
        return BrowserHandle(result["token"], datetime.fromisoformat(result["expires_at"]))

    def enroll(self, source, org, flow, token, password):
        return self._call(self._enrollment, "enroll", source, org, flow, handle=token, value=password) is True

    def redeem_for_browser(self, source, org, flow, challenge):
        return self._handle(self._call(self._platform, "redeem", source, org, flow, value=challenge))

    def verify_for_browser(self, source, org, flow, handle, password):
        return self._handle(self._call(self._password, "verify_password", source, org, flow, handle=handle, value=password))

    def setup_image(self, source, org, flow, handle):
        image = self._call(self._mfa, "setup_image", source, org, flow, handle=handle)
        return base64.b64decode(image, validate=True) if image else None

    def verify(self, source, org, flow, handle, code):
        return self._call(self._mfa, "verify_totp", source, org, flow, handle=handle, value=code) is True


def create_worker_activation_app(origin, enrollment, platform, password, mfa, report_handoff_failure):
    """Bind HTTPS only to browser channels. The gateway receives no control or DB endpoint."""
    workers = _BrowserWorkers(enrollment, platform, password, mfa, "127.0.0.1")
    return create_activation_app(
        origin, workers, workers, workers, workers, report_handoff_failure, setup_image=workers.setup_image,
    )
