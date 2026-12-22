"""Step 43.7a isolated TLS, identity, delivery and PostgreSQL integration."""
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import secrets
import socket
import ssl
import sys
import time
import traceback
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

import pyotp
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from activation_concurrency import SERVICE_LOGINS, api, connect, require, verify_target_environment
from activation_integration import TestCustody

from backend.activation_browser import _png, create_activation_app
from backend.activation_crypto import (
    VerificationUnavailable, create_password_hash, open_factor, token_digest, totp_counter, verify_password,
)
from backend.activation_handoff import Appointment, ApprovalRequest, EnrollmentHandoff, IndependentApproval, OperatorApproval
from backend.initial_admin_activation import ActivationDatabase, MFAActivation, PasswordActivation, PlatformActivation


class LocalProviders:
    """Single-process synthetic registry with actual password/TOTP login and scoped one-use delivery."""

    def __init__(self):
        self.accounts = {}
        self.sessions = {}
        self.appointments = {}
        self.decisions = {}
        self.verified_recipients = set()
        self.mail = {}
        self.lock = Lock()
        self.fail_delivery = False

    def new_account(self, permissions=()):
        identity, password, seed = uuid4(), secrets.token_urlsafe(24), pyotp.random_base32()
        self.accounts[identity] = (create_password_hash(password), seed, permissions, -1)
        return identity, password, seed

    def login(self, identity, password, code):
        with self.lock:
            verifier, seed, permissions, previous = self.accounts[identity]
            now = datetime.now(timezone.utc)
            counter = totp_counter(base64.b32decode(seed), code, now.timestamp())
            if counter is None or counter <= previous or not verify_password(verifier, password, "UTF8_NFC_V1"):
                raise VerificationUnavailable("Local test identity verification denied")
            self.accounts[identity] = (verifier, seed, permissions, counter)
            session = uuid4()
            self.sessions[session] = (identity, now)
            return session

    def decide(self, session, reference, purpose, permission):
        identity, mfa_at = self.sessions[session]
        if permission not in self.accounts[identity][2]:
            raise VerificationUnavailable("Operator privilege denied")
        decision = uuid4()
        self.decisions[decision] = OperatorApproval(identity, self.appointments[reference], purpose, permission, mfa_at)
        return decision

    def appointment(self, reference):
        record = self.appointments.get(reference)
        if record is None or record.recipient not in self.verified_recipients:
            raise VerificationUnavailable("Verified appointment and delivery required")
        return record

    def operator_approval(self, reference):
        decision = self.decisions.get(reference)
        if decision is None or decision.permission not in self.accounts[decision.operator][2]:
            raise VerificationUnavailable("Operator authority unavailable")
        return decision

    def consume_approvals(self, proof, approval, appointment):
        with self.lock:
            if any(self.operator_approval(ref).appointment != self.appointment(appointment.reference)
                   for ref in (proof, approval)):
                raise VerificationUnavailable("Appointment changed before approval consumption")
            del self.decisions[proof]
            del self.decisions[approval]

    def send(self, recipient, purpose, org, correlation, value):
        with self.lock:
            key = recipient, purpose, correlation
            if self.fail_delivery or recipient not in self.verified_recipients or key in self.mail:
                raise VerificationUnavailable("Local protected delivery failed")
            self.mail[key] = (org, value)

    def receive(self, session, purpose, correlation):
        with self.lock:
            recipient, _ = self.sessions[session]
            return self.mail.pop((recipient, purpose, correlation), None)


@contextmanager
def admission(operation, source, organization):
    yield source == "127.0.0.1" and organization > 0


class LocalAdmission:
    reserve = staticmethod(admission)


@contextmanager
def tls_server(build_app, temp_root, *, export_cert=False, port=0):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=15))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256())
    )
    cert = certificate.public_bytes(serialization.Encoding.PEM)
    with TemporaryDirectory(dir=temp_root, prefix="browser-tls-") as directory, socket.socket() as sock:
        cert_path, key_path = Path(directory) / "tls.pem", Path(directory) / "tls.key"
        cert_path.write_bytes(cert)
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ))
        sock.bind(("127.0.0.1", port))
        sock.listen()
        origin = f"https://127.0.0.1:{sock.getsockname()[1]}"
        context = ssl.create_default_context(cadata=cert.decode("ascii"))
        server = uvicorn.Server(uvicorn.Config(
            build_app(origin), ssl_certfile=str(cert_path), ssl_keyfile=str(key_path),
            log_level="critical", access_log=False, proxy_headers=False, ws="none",
        ))
        thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 8
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.05)
            require(server.started, "Isolated TLS server failed to start")
            yield origin, cert.decode("ascii") if export_cert else context
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            require(not thread.is_alive(), "Isolated TLS server failed to stop")


def post(origin, context, endpoint, payload, *, cookie="", headers=None, expected=204):
    request_headers = {"Origin": origin, "Content-Type": "application/json", "X-FaceAccess-Activation": "1"}
    if cookie:
        request_headers["Cookie"] = cookie
    for name, value in (headers or {}).items():
        if value is None:
            request_headers.pop(name)
        else:
            request_headers[name] = value
    request = Request(origin + "/activation/" + endpoint, json.dumps(payload).encode(), request_headers)
    try:
        response = urlopen(request, context=context, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        data = response.read()
        if expected is not None:
            require(response.status == expected, f"{endpoint}: expected HTTP {expected}, got {response.status}")
        require(response.headers["Cache-Control"] == "no-store" and response.headers["Referrer-Policy"] == "no-referrer",
                "Sensitive response cache or referrer policy missing")
        require(response.headers["Access-Control-Allow-Origin"] is None, "Unexpected cross-origin access")
        if response.status >= 400:
            require(data == b'{"status":"denied"}' and response.headers["Set-Cookie"] is None, "Denial leaked data")
        return (response.status, response.headers, data) if expected is None else (response.headers, data)


def cookie_value(headers, max_age):
    value = headers["Set-Cookie"]
    require(value is not None and value.startswith("__Host-fa-activation=") and "Domain=" not in value
            and all(x in value for x in ("Secure", "HttpOnly", "Path=/", "SameSite=strict")), "Cookie flags incorrect")
    fields = dict(part.strip().split("=", 1) for part in value.split(";")[1:] if "=" in part)
    require(0 < int(fields["Max-Age"]) <= max_age, "Cookie lifetime exceeds selected bound")
    return value.split(";")[0]


def expect_denied(action):
    try:
        action()
    except VerificationUnavailable:
        return
    raise AssertionError("Independent approval unexpectedly succeeded")


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected test owner")
    with connect(port, admin, "browser_test_observer", autocommit=True) as inspector:
        target = inspector.execute("SELECT current_setting('server_version_num') AS version,"
                                   " current_setting('data_directory') AS directory").fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["directory"],
                "Unexpected PostgreSQL cluster")

        def db(authority, role):
            return ActivationDatabase(lambda: connect(port, SERVICE_LOGINS[role], "browser_" + authority), authority)

        provider, local_admission, custody = LocalProviders(), LocalAdmission(), TestCustody()
        identity = IndependentApproval(provider, provider)
        platform_db = db("platform", "platform")
        platform = PlatformActivation(platform_db, local_admission, identity)
        enrollment = EnrollmentHandoff(db("enrollment_approval", "provisioning"),
                                       db("enrollment", "authentication"), identity, local_admission)
        password = PasswordActivation(db("password", "password"), local_admission)
        mfa_db = db("mfa", "mfa")
        mfa = MFAActivation(mfa_db, local_admission, custody, lambda: True)
        source = provider.new_account(("proof", "approve"))
        approver = provider.new_account(("approve",))
        applicant = provider.new_account()

        def login(account):
            actor, phrase, seed = account
            return provider.login(actor, phrase, pyotp.TOTP(seed).now())

        expect_denied(lambda: provider.login(source[0], secrets.token_urlsafe(24), pyotp.TOTP(source[2]).now()))
        good_code = pyotp.TOTP(source[2]).now()
        bad_code = f"{(int(good_code) + 1) % 1000000:06d}"
        expect_denied(lambda: provider.login(source[0], source[1], bad_code))
        proof_session, approver_session, applicant_session = map(login, (source, approver, applicant))
        expect_denied(lambda: login(source))
        provision, enrollment_id, reference = uuid4(), uuid4(), uuid4()
        with connect(port, SERVICE_LOGINS["provisioning"], "browser_provisioning") as conn:
            subject = api(conn, "provision_organization",
                          ("Browser test", "browser-" + provision.hex, "Synthetic", "Test", "Administrator",
                           "admin", provision))
        org, user = subject["organization_id"], subject["administrator_user_id"]
        record = Appointment(reference, applicant[0], applicant[0], org, user, provision, enrollment_id)
        provider.appointments[reference] = record

        def evidence(purpose, approving=approver_session):
            return ApprovalRequest(reference, provider.decide(proof_session, reference, purpose, "proof"),
                                   provider.decide(approving, reference, purpose, "approve"))

        expect_denied(lambda: provider.decide(applicant_session, reference, "initial_enrollment", "approve"))
        expect_denied(lambda: enrollment.authorize(evidence("initial_enrollment")))
        provider.verified_recipients.add(applicant[0])
        expect_denied(lambda: enrollment.authorize(evidence("initial_enrollment", approving=proof_session)))
        expect_denied(lambda: enrollment.authorize(evidence("activation_issue")))
        stale = evidence("initial_enrollment")
        provider.decisions[stale.proof] = replace(provider.decisions[stale.proof], mfa_at=datetime.now(timezone.utc) - timedelta(minutes=6))
        expect_denied(lambda: enrollment.authorize(stale))
        self_approval = replace(record, applicant=approver[0])
        provider.appointments[reference] = self_approval
        expect_denied(lambda: enrollment.authorize(evidence("initial_enrollment")))
        provider.appointments[reference] = replace(record, legacy_ref=uuid4())
        expect_denied(lambda: enrollment.authorize(evidence("initial_enrollment")))
        provider.appointments[reference] = record
        changed = evidence("initial_enrollment")
        provider.appointments[reference] = replace(record, enrollment_id=uuid4())
        expect_denied(lambda: enrollment.authorize(changed))
        provider.appointments[reference] = record
        approval = evidence("initial_enrollment")
        enrollment.authorize(approval)
        expect_denied(lambda: enrollment.authorize(approval))
        require(provider.receive(approver_session, "enrollment", enrollment_id) is None, "Peer read applicant handoff")
        _, ticket = provider.receive(applicant_session, "enrollment", enrollment_id)
        require(provider.receive(applicant_session, "enrollment", enrollment_id) is None, "Enrollment redisplayed")
        print("43.7a passed: real local operator MFA, independent approval and protected one-use delivery", flush=True)

        incidents = []
        phrase = "Synthetic enrollment " + secrets.token_urlsafe(16)
        with tls_server(lambda origin: create_activation_app(
            origin, enrollment, platform, password, mfa, lambda *summary: incidents.append(summary),
        ), Path(target["directory"]).parent) as (origin, context):
            def request(endpoint, payload, **kwargs):
                return post(origin, context, endpoint, payload, **kwargs)

            enroll_data = {"organization": org, "flow": str(enrollment_id), "token": ticket, "password": phrase}
            request("enroll", dict(enroll_data, organization=org + 1), expected=403)
            request("enroll", enroll_data)
            request("enroll", enroll_data, expected=403)
            # A known lost out-of-band delivery closes the issued flow before reissue.
            provider.fail_delivery = True
            expect_denied(lambda: platform.issue(evidence("activation_issue")))
            provider.fail_delivery = False
            lost = inspector.execute(
                "SELECT state,close_reason FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=%s",
                (org,)).fetchone()
            require(lost == {"state": "CANCELLED", "close_reason": "HANDOFF_LOST"}, "Lost delivery left usable flow")

            def redeem_flow():
                flow = platform.issue(evidence("activation_issue"))
                require(flow is not None, "Expected new activation challenge")
                _, challenge = provider.receive(applicant_session, "activation", flow)
                locator = {"organization": org, "flow": str(flow)}
                return flow, locator, dict(locator, challenge=challenge)

            flow, locator, redemption = redeem_flow()
            for headers in ({"Origin": None}, {"Origin": origin + ".example.test"},
                            {"X-FaceAccess-Activation": None}, {"Content-Type": "text/plain"}):
                request("redeem", redemption, headers=headers, expected=403)
            request("redeem", dict(redemption, challenge="!" * 43), expected=403)
            request("redeem", dict(redemption, organization=org + 1), expected=403)
            request("redeem", dict(redemption, flow=str(uuid4())), expected=403)
            request("redeem?unexpected=1", redemption, expected=403)
            request("redeem", dict(redemption, challenge="z" * 3000), expected=413)
            headers, data = request("redeem", redemption)
            handle = cookie_value(headers, 600)
            require(not data, "Handle leaked outside the cookie")
            request("redeem", redemption, expected=403)
            request("password", dict(locator, password=phrase), expected=403)
            request("password", dict(locator, password="Synthetic incorrect"), cookie=handle, expected=403)
            headers, _ = request("password", dict(locator, password=phrase), cookie=handle)
            rotated = cookie_value(headers, 300)
            require(rotated != handle, "Password did not rotate browser handle")
            request("totp/setup", locator, cookie=handle, expected=403)
            # Failure after pending-factor commit. The seed never reaches the browser.
            with patch("backend.activation_browser._png", side_effect=RuntimeError("private rendering error")):
                request("totp/setup", locator, cookie=rotated, expected=503)
            require(incidents == [("factor_setup", org, flow)], "Failure report exposed payload or lost the locator")
            request("totp/setup", locator, cookie=rotated, expected=403)
            require(platform.reconcile_handoff(evidence("activation_cancel"), flow) == "CLOSED",
                    "Protected lost-handoff reconciliation did not close flow")
            require(mfa_db.call("revoke_closed_pending_totp", org, flow)["code"] == "REVOKED", "Cleanup failed")
            request("totp/setup", locator, cookie=rotated, expected=403)
            print("43.7a passed: TLS, origin/CSRF, rotated secure cookies, lost delivery and QR failure reconciliation",
                  flush=True)

            flow, locator, redemption = redeem_flow()
            headers, _ = request("redeem", redemption)
            handle = cookie_value(headers, 600)
            headers, _ = request("password", dict(locator, password=phrase), cookie=handle)
            rotated = cookie_value(headers, 300)
            def setup_qr():
                try:
                    return request("totp/setup", locator, cookie=rotated, expected=None)
                except Exception:
                    raise AssertionError("Concurrent QR request failed") from None

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
                results = list(workers.map(lambda _: setup_qr(), range(2)))
            require(sorted(status for status, _, _ in results) == [200, 403],
                    "Concurrent QR setup returned more or fewer than one image")
            _, headers, png = next(result for result in results if result[0] == 200)
            require(headers["Content-Type"] == "image/png" and png.startswith(b"\x89PNG\r\n\x1a\n"),
                    "Expected a local PNG response")
            request("totp/setup", locator, cookie=rotated, expected=403)
            factor = inspector.execute(
                "SELECT mfa_factor_id,mfa_secret_encrypted,mfa_key_ref FROM faceaccess.user_credential"
                " WHERE organization_id=%s AND credential_type='TOTP' AND revoked_at IS NULL", (org,)).fetchone()
            seed = open_factor(custody, org, user, factor["mfa_factor_id"], factor["mfa_secret_encrypted"], factor["mfa_key_ref"])
            encoded = base64.b32encode(seed).decode("ascii")
            require(png == _png(encoded), "QR is not bound to the committed pending factor")
            request("totp/verify", dict(locator, code="000000", accepted_counter=1), cookie=rotated, expected=403)
            # Smoke-test the browser continuation; the full V08 failure matrix stays pending.
            headers, _ = request("totp/verify", dict(locator, code=pyotp.TOTP(encoded).now()), cookie=rotated)
            require("Max-Age=0" in headers["Set-Cookie"], "Activation handle survived successful confirmation")
            request("totp/verify", dict(locator, code=pyotp.TOTP(encoded).now()), cookie=rotated, expected=403)

        # Independent digest serialization vector, without using a persisted token.
        token = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        flow_id = UUID("00112233-4455-6677-8899-aabbccddeeff")
        vector = hashlib.sha256(b"FA_ACT_CHALLENGE_V1" + bytes.fromhex("0000000000000001"
                               "00112233445566778899aabbccddeeff") + bytes(range(32))).digest()
        require(token_digest(b"FA_ACT_CHALLENGE_V1", 1, flow_id, token) == vector
                and token_digest(b"FA_ACT_HANDLE_V1", 1, flow_id, token) != vector,
                "Canonical token digest vector failed")
        print("43.7a passed: committed one-time PNG QR, bound code continuation and digest vector", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"43.7a assertion failed: {error}", file=sys.stderr)
        else:
            print(f"43.7a failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
