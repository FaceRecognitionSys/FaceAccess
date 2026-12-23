"""Isolated, loopback TLS 1.3 device listener with transport-bound X.509 identity."""

import re
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from uvicorn.protocols.http.h11_impl import H11Protocol

from .device_management_api import DeviceEnrollmentRequest, DeviceIdentity, DeviceIdentityRequest
from .device_management_worker import enrollment_digest
from .terminal_password import TerminalProofRecord, TerminalVerifyRequest

_IDENTITY = re.compile(r"urn:faceaccess:device:([1-9][0-9]{0,18}):([1-9][0-9]{0,18})")
_PEER = "faceaccess.verified_device_peer"


@dataclass(frozen=True)
class DevicePeer:
    organization: int
    device: int
    fingerprint: str
    not_before: datetime
    expires: datetime


def _verified_peer(tls):
    if tls is None or tls.version() != "TLSv1.3" or tls.session_reused:
        return None
    der = tls.getpeercert(binary_form=True)
    if der is None:
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
        usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in usage or len(names) != 1:
            return None
        uris = names.get_values_for_type(x509.UniformResourceIdentifier)
        identity = _IDENTITY.fullmatch(uris[0]) if uris else None
        if identity is None:
            return None
        organization, device = map(int, identity.groups())
        if max(organization, device) >= 2**63:
            return None
        return DevicePeer(organization, device, cert.fingerprint(hashes.SHA256()).hex(),
                          cert.not_valid_before_utc, cert.not_valid_after_utc)
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
        return None


class DeviceTLSProtocol(H11Protocol):
    """Inject peer identity into the ASGI scope from this exact TLS connection."""

    def connection_made(self, transport):
        super().connection_made(transport)
        peer = _verified_peer(transport.get_extra_info("ssl_object"))
        app = self.app

        async def with_peer(scope, receive, send):
            scope[_PEER] = peer
            await app(scope, receive, send)

        self.app = with_peer


def _denied(status=403):
    return JSONResponse({"status": "denied"}, status_code=status, headers={"Cache-Control": "no-store"})


def create_device_app(identity, *, terminal=None):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.middleware("http")
    async def authenticate(request, call_next):
        peer = request.scope.get(_PEER)
        if (not isinstance(peer, DevicePeer) or request.url.scheme != "https" or request.url.query
                or not peer.not_before <= datetime.now(timezone.utc) < peer.expires
                or request.method != "POST" or request.headers.getlist("content-type") != ["application/json"]):
            return _denied()
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    async def dispatch(request, operation, model):
        peer = request.scope[_PEER]
        fields = dict(org=peer.organization, device=peer.device, fingerprint=peer.fingerprint,
                      certificate_expiry=peer.expires.isoformat())
        try:
            body = bytearray()
            async for part in request.stream():
                limit = 4096 if operation == "terminal_password" else 1024
                if len(body) + len(part) > limit:
                    return _denied(413)
                body.extend(part)
            data = model.model_validate_json(body)
            if operation == "enroll":
                fields["digest"] = enrollment_digest(data.enrollment_secret).hex()
            elif operation == "terminal_password":
                fields.update(data.model_dump(mode="json"))
        except ValueError:
            return _denied(422)
        try:
            worker = terminal if operation == "terminal_password" else identity
            result = await run_in_threadpool(worker.call, operation, **fields)
            if result == {"admitted": False}:
                return _denied(429)
            if result is None:
                return _denied()
            if operation == "enroll":
                return Response(status_code=204) if result == {"enrolled": True} else _denied(503)
            if operation == "terminal_password":
                return JSONResponse(TerminalProofRecord.model_validate(result).model_dump(mode="json"))
            return JSONResponse(DeviceIdentity.model_validate(result).model_dump(mode="json"))
        except Exception:
            return _denied(503)

    @app.post("/device/enroll")
    async def enroll(request: Request):
        return await dispatch(request, "enroll", DeviceEnrollmentRequest)

    @app.post("/device/identity")
    async def verify(request: Request):
        return await dispatch(request, "identity", DeviceIdentityRequest)

    if terminal is not None:
        @app.post("/device/password/verify")
        async def verify_password(request: Request):
            return await dispatch(request, "terminal_password", TerminalVerifyRequest)

    return app


def create_device_server(identity, *, port, certificate, private_key, client_ca, terminal=None):
    """Load only this listener's server key and dedicated client CA trust anchor."""
    config = uvicorn.Config(create_device_app(identity, terminal=terminal), host="127.0.0.1", port=port, http=DeviceTLSProtocol,
                            ws="none", lifespan="off", proxy_headers=False, access_log=False, timeout_keep_alive=5,
                            limit_concurrency=32)
    config.load()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.options |= ssl.OP_NO_TICKET
    context.num_tickets = 0
    context.load_cert_chain(certificate, private_key)
    context.load_verify_locations(cafile=client_ca)
    config.ssl = context
    return uvicorn.Server(config)
