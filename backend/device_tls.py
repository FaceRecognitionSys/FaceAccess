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

from .access_decision import AccessDecisionRecord, AccessDecisionRequest
from .controller_diagnostics import ControllerDiagnostics
from .device_management_api import DeviceEnrollmentRequest, DeviceIdentity, DeviceIdentityRequest
from .device_management_worker import enrollment_digest
from .facial_terminal import FacialTerminalRequest, while_connected
from .software_gate import GateFinish, GateFinishReceipt, GateStart, GateStartReceipt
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


def bind_controller_diagnostics(peer: DevicePeer, access_point_id, probe_identity, worker, **options):
    """Compose local diagnostics using the peer captured by the trusted TLS listener."""
    if not isinstance(peer, DevicePeer):
        raise ValueError("Verified controller required")

    def record(event):
        return worker.call("observe", org=peer.organization, device=peer.device, fingerprint=peer.fingerprint,
                           certificate_expiry=peer.expires.isoformat(), event_id=str(event.event_id),
                           kind=event.kind, sampled_ns=event.sampled_ns)

    return ControllerDiagnostics((peer.organization, peer.device, access_point_id), probe_identity, record, **options)


def create_device_app(identity, *, terminal=None, access_decision=None, facial_recognition=None, software_gate=None):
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

    async def dispatch(request, worker, operation, model, response_model=None, *, max_body=1024):
        peer = request.scope[_PEER]
        fields = dict(org=peer.organization, device=peer.device, fingerprint=peer.fingerprint,
                      certificate_expiry=peer.expires.isoformat())
        try:
            body = bytearray()
            async for part in request.stream():
                if len(body) + len(part) > max_body:
                    return _denied(413)
                body.extend(part)
            data = model.model_validate_json(body)
            if operation == "enroll":
                fields["digest"] = enrollment_digest(data.enrollment_secret).hex()
            else:
                fields.update(data.model_dump(mode="json"))
        except ValueError:
            return _denied(422)
        try:
            result = await run_in_threadpool(worker.call, operation, **fields)
            if result == {"admitted": False}:
                return _denied(429)
            if result is None:
                return _denied()
            if response_model is None:
                return Response(status_code=204) if result == {"enrolled": True} else _denied(503)
            return JSONResponse(response_model.model_validate(result).model_dump(mode="json"))
        except Exception:
            return _denied(503)

    @app.post("/device/enroll")
    async def enroll(request: Request):
        return await dispatch(request, identity, "enroll", DeviceEnrollmentRequest)

    @app.post("/device/identity")
    async def verify(request: Request):
        return await dispatch(request, identity, "identity", DeviceIdentityRequest, DeviceIdentity)

    if terminal is not None:
        @app.post("/device/password/verify")
        async def verify_password(request: Request):
            return await dispatch(request, terminal, "terminal_password", TerminalVerifyRequest, TerminalProofRecord, max_body=4096)

    if access_decision is not None:
        @app.post("/device/access/authorize")
        async def authorize_access(request: Request):
            return await dispatch(request, access_decision, "access_decision", AccessDecisionRequest, AccessDecisionRecord)

    if software_gate is not None:
        @app.post("/device/simulation/start")
        async def start_simulation(request: Request):
            return await dispatch(request, software_gate, "start", GateStart, GateStartReceipt, max_body=512)

        @app.post("/device/simulation/finish")
        async def finish_simulation(request: Request):
            return await dispatch(request, software_gate, "finish", GateFinish, GateFinishReceipt, max_body=512)

    if facial_recognition is not None:
        @app.post("/device/access/face")
        async def authorize_face(request: Request):
            try:
                attempt = await FacialTerminalRequest.read(request)
            except ValueError:
                return _denied(422)

            def recognize(cancel):
                return facial_recognition.recognize(request.scope[_PEER], cancel, attempt_id=attempt)

            outcome = (await while_connected(request, recognize)).outcome
            if outcome in {"GRANTED", "DENIED"}:
                return JSONResponse({"result": outcome})
            if outcome in {"UNKNOWN", "AMBIGUOUS", "INCONCLUSIVE", "SUSPECTED_PRESENTATION_ATTACK"}:
                return _denied()
            return _denied(429 if outcome == "BUSY" else 503)

    return app


def create_device_server(identity, *, port, certificate, private_key, client_ca, terminal=None,
                         access_decision=None, facial_recognition=None, software_gate=None):
    """Load only this listener's server key and dedicated client CA trust anchor."""
    app = create_device_app(identity, terminal=terminal, access_decision=access_decision,
                            facial_recognition=facial_recognition, software_gate=software_gate)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, http=DeviceTLSProtocol,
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
