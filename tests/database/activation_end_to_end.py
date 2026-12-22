"""43.7c protected HTTPS acceptance with separately spawned worker processes."""

import base64
import concurrent.futures
import json
import multiprocessing as mp
import secrets
import ssl
import sys
import time
import traceback
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from dataclasses import asdict
from datetime import datetime, timedelta
from functools import partial
from io import StringIO
from pathlib import Path
from threading import Lock, Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg import sql

from activation_browser_integration import LocalProviders, cookie_value, expect_denied, post, tls_server
from activation_concurrency import SERVICE_LOGINS, api, connect, require, verify_target_environment
from activation_runtime_integration import custody, process, worker

from backend.activation_crypto import VerificationUnavailable, open_factor
from backend.activation_gateway import EnrollmentGrantChannel, approval_payload, create_worker_activation_app
from backend.activation_handoff import Appointment, ApprovalRequest, EnrollmentIssuer, IndependentApproval, OperatorApproval
from backend.activation_runtime import PrivateClient, RemoteCustody, SharedAdmission, receive, send, serve
from backend.activation_workers import run_activation_worker
from backend.initial_admin_activation import ActivationDatabase


def appointment_payload(appointment):
    return {key: str(value) if isinstance(value, UUID) else value for key, value in asdict(appointment).items()}


def appointment_record(data):
    return Appointment(**{key: UUID(value) if isinstance(value, str) and key != "legacy_profile" else value
                          for key, value in data.items()})


class EvidenceClient:
    """Provider fixture access via a role-scoped inherited channel."""

    def __init__(self, endpoint):
        self.endpoint = endpoint
        self.client = None

    def call(self, operation, **fields):
        if self.client is None:
            self.client = PrivateClient(self.endpoint)
        return self.client.call(operation, **fields)

    def appointment(self, reference):
        return appointment_record(self.call("appointment", reference=str(reference)))

    def operator_approval(self, reference):
        row = self.call("operator", reference=str(reference))
        return OperatorApproval(UUID(row["operator"]), appointment_record(row["appointment"]),
                                row["purpose"], row["permission"], datetime.fromisoformat(row["mfa_at"]))

    def consume_approvals(self, proof, approval, appointment):
        self.call("consume", proof=str(proof), approval=str(approval), appointment=appointment_payload(appointment))

    def send(self, recipient, purpose, org, correlation, value):
        self.call("deliver", recipient=str(recipient), purpose=purpose, org=org, correlation=str(correlation), value=value)


@contextmanager
def evidence_channel(provider, *, platform):
    service, endpoint = mp.Pipe()

    def dispatch(operation, **fields):
        if getattr(provider, "unavailable", False):
            raise VerificationUnavailable("Synthetic provider private diagnostic")
        if operation == "appointment":
            return appointment_payload(provider.appointment(UUID(fields["reference"])))
        if not platform:
            raise VerificationUnavailable("Evidence channel is recipient-check only")
        if operation == "operator":
            row = provider.operator_approval(UUID(fields["reference"]))
            return dict(operator=str(row.operator), appointment=appointment_payload(row.appointment),
                        purpose=row.purpose, permission=row.permission, mfa_at=row.mfa_at.isoformat())
        if operation == "consume":
            provider.consume_approvals(UUID(fields["proof"]), UUID(fields["approval"]), appointment_record(fields["appointment"]))
            return None
        if operation == "deliver" and fields["purpose"] == "activation":
            provider.send(UUID(fields["recipient"]), fields["purpose"], fields["org"],
                          UUID(fields["correlation"]), fields["value"])
            return None
        raise VerificationUnavailable("Operation outside provider authority")

    thread = Thread(target=serve, args=(service, dispatch), daemon=True)
    thread.start()
    with endpoint:
        client = EvidenceClient(endpoint)
        yield IndependentApproval(client, client)
    thread.join(3)


def gateway_process(browser_channels, monitoring, root, tls_port):
    clients = tuple(PrivateClient(endpoint) for endpoint in browser_channels)
    output, incidents, incident_lock = StringIO(), [], Lock()

    def report(operation, org, flow):
        with incident_lock:
            incidents.append([operation, org, str(flow)])

    with redirect_stdout(output), redirect_stderr(output):
        with tls_server(lambda origin: create_worker_activation_app(origin, *clients, report),
                        root, export_cert=True, port=tls_port) as (origin, certificate):
            send(monitoring, {"origin": origin, "certificate": certificate})
            receive(monitoring)
    send(monitoring, {"output": output.getvalue(), "incidents": incidents})


@contextmanager
def gateway(channels, root, reports, tls_port=0):
    parent, child = mp.Pipe()
    with process(gateway_process, (channels, child, root, tls_port)) as instance:
        child.close()
        with parent:
            require(parent.poll(12), "HTTPS gateway did not start")
            info = receive(parent)
            context = ssl.create_default_context(cadata=info["certificate"])
            try:
                yield info["origin"], context, instance.pid
            finally:
                send(parent, {"stop": True})
                require(parent.poll(12), "Gateway did not return minimized diagnostic capture")
                reports.append(receive(parent))
                instance.join(8)
                require(instance.exitcode == 0, "Gateway did not exit cleanly")


def logged_worker(log_path, *args, **kwargs):
    with open(log_path, "x", encoding="utf-8", buffering=1) as output:
        with redirect_stdout(output), redirect_stderr(output):
            run_activation_worker(*args, **kwargs)


def bind_worker(stack, port, limiter, root, role, *, authority=None, custody_channel=None, controlled=False):
    parent, child = mp.Pipe() if controlled else (None, None)
    if parent is not None:
        stack.callback(parent.close)
    browser, pid = stack.enter_context(worker(
        port, role, limiter, "e2e", authority=authority, custody_channel=custody_channel, control_channel=child, raw=True,
        entry=partial(logged_worker, root / f"worker-{role}.log"),
    ))
    return browser, PrivateClient(parent) if controlled else None, pid


def sql_snapshot(conn, org):
    return conn.execute(
        "SELECT (SELECT count(*) FROM faceaccess.app_user WHERE organization_id=%s AND is_active) AS active,"
        " (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=%s AND action='initial_admin_activated') AS receipts,"
        " (SELECT count(*) FROM faceaccess.auth_session WHERE organization_id=%s) AS sessions,"
        " (SELECT count(*) FROM faceaccess.auth_refresh_token WHERE organization_id=%s) AS refresh,"
        " (SELECT count(*) FROM faceaccess.access_log WHERE organization_id=%s) AS access,"
        " (SELECT count(*) FROM faceaccess.gate_command WHERE organization_id=%s) AS commands",
        (org,) * 6,
    ).fetchone()


def age_pending(conn, org, flow):
    """Move a test-only challenge row beyond the deadline without changing the database clock."""
    row = conn.execute(
        "SELECT * FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=%s AND flow_id=%s",
        (org, flow),
    ).fetchone()
    require(row["state"] == "CHALLENGE_PENDING", "Expected known pending challenge")
    row["expires_at"] = row["created_at"] - timedelta(seconds=1)
    row["created_at"] = row["expires_at"] - timedelta(minutes=10)
    with conn.transaction():
        conn.execute("DELETE FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=%s AND flow_id=%s",
                     (org, flow))
        query = sql.SQL("INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow ({}) VALUES ({})").format(
            sql.SQL(",").join(map(sql.Identifier, row)), sql.SQL(",").join(sql.Placeholder() for _ in row))
        conn.execute(query, tuple(row.values()))


def absent(canaries, data):
    require(all(secret and secret not in data for secret in canaries), "Sensitive material appeared in a diagnostic surface")


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable cluster owner")
    with connect(port, admin, "e2e_observer", autocommit=True) as observer, ExitStack() as stack:
        target = observer.execute(
            "SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data"
        ).fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"], "Unexpected test cluster")
        root = Path(target["data"]).parent
        # Minimize log detail in the disposable instance. Production logging remains a release gate.
        for statement in (
            "ALTER SYSTEM SET log_parameter_max_length TO 0",
            "ALTER SYSTEM SET log_parameter_max_length_on_error TO 0",
            "ALTER SYSTEM SET log_min_error_statement TO 'panic'",
            "ALTER SYSTEM SET log_error_verbosity TO 'terse'",
        ):
            observer.execute(statement)
        observer.execute("SELECT pg_reload_conf()")
        deadline = time.monotonic() + 3
        while observer.execute("SHOW log_error_verbosity").fetchone()["log_error_verbosity"] != "terse":
            require(time.monotonic() < deadline, "Isolated log settings not applied")
            time.sleep(0.05)

        provider = LocalProviders()
        persona = [provider.new_account(roles) for roles in (("proof",), ("approve",), ())]
        proof, approver, applicant = (provider.login(user, password, pyotp.TOTP(seed).now()) for user, password, seed in persona)
        recipient = persona[2][0]
        provider.verified_recipients.add(recipient)
        pii = "Synthetic-" + secrets.token_hex(12)
        phrase = "Synthetic " + secrets.token_urlsafe(24)
        canaries = [pii.encode(), phrase.encode()]
        reports = []
        monotonic = [time.monotonic()]
        limiter = SharedAdmission(monotonic=lambda: monotonic[0])
        monotonic[0] += 300
        master_key = AESGCM.generate_key(bit_length=256)
        mfa_custody, service = stack.enter_context(custody(master_key))
        inspect_custody, _ = stack.enter_context(custody(master_key))
        verifier_custody = RemoteCustody(PrivateClient(inspect_custody))
        platform_authority = stack.enter_context(evidence_channel(provider, platform=True))
        enrollment_authority = stack.enter_context(evidence_channel(provider, platform=False))
        enrollment, grant_control, enroll_pid = bind_worker(stack, port, limiter, root, "enrollment",
                                                            authority=enrollment_authority, controlled=True)
        platform, control, platform_pid = bind_worker(stack, port, limiter, root, "platform",
                                                      authority=platform_authority, controlled=True)
        password, _, password_pid = bind_worker(stack, port, limiter, root, "password")
        mfa, mfa_control, mfa_pid = bind_worker(stack, port, limiter, root, "mfa",
                                               custody_channel=mfa_custody, controlled=True)
        channels = (enrollment, platform, password, mfa)
        issuer = EnrollmentIssuer(
            ActivationDatabase(lambda: connect(port, SERVICE_LOGINS["provisioning"], "e2e_enrollment_issuer"),
                               "enrollment_approval"),
            IndependentApproval(provider, provider), EnrollmentGrantChannel(grant_control),
        )
        require(len({enroll_pid, platform_pid, password_pid, mfa_pid}) == 4, "Worker process separation failed")

        def evidence(record, purpose):
            return ApprovalRequest(record.reference, provider.decide(proof, record.reference, purpose, "proof"),
                                   provider.decide(approver, record.reference, purpose, "approve"))

        def provision():
            request_id = uuid4()
            with connect(port, SERVICE_LOGINS["provisioning"], "e2e_provisioning") as conn:
                row = api(conn, "provision_organization",
                          ("Isolated " + request_id.hex, "e2e-" + request_id.hex, pii,
                           pii, "Test", "admin", request_id))
            record = Appointment(uuid4(), recipient, recipient, row["organization_id"], row["administrator_user_id"],
                                 request_id, uuid4())
            provider.appointments[record.reference] = record
            return record

        def enroll(request, record):
            request("enroll", {"organization": record.organization_id, "flow": str(record.enrollment_id),
                               "token": _issue_enrollment(record), "password": phrase})

        def _issue_enrollment(record):
            issuer.authorize(evidence(record, "initial_enrollment"))
            _, token = provider.receive(applicant, "enrollment", record.enrollment_id)
            canaries.append(token.encode())
            require(not sql_snapshot(observer, record.organization_id)["active"], "Enrollment activated account")
            return token

        def issue(record):
            flow = control.call("issue", value=approval_payload(evidence(record, "activation_issue")))
            require(bool(flow), "Expected an authorized flow")
            org, challenge = provider.receive(applicant, "activation", UUID(flow))
            require(org == record.organization_id, "Challenge tenant was not bound")
            canaries.append(challenge.encode())
            return dict(organization=org, flow=flow), challenge

        def password_stage(request, locator, challenge):
            headers, data = request("redeem", dict(locator, challenge=challenge))
            require(not data, "Redeem leaked secret payload")
            original = cookie_value(headers, 600)
            headers, data = request("password", dict(locator, password=phrase), cookie=original)
            require(not data, "Password response leaked proof")
            rotated = cookie_value(headers, 300)
            require(original != rotated, "Password did not rotate browser cookie")
            canaries.extend(value.split("=", 1)[1].encode() for value in (original, rotated))
            return rotated

        def readable_factor(locator):
            row = observer.execute(
                "SELECT c.user_id,c.mfa_factor_id,c.mfa_secret_encrypted,c.mfa_key_ref FROM faceaccess.user_credential c"
                " JOIN faceaccess_auth_internal.initial_admin_activation_flow f"
                " ON c.organization_id=f.organization_id AND c.credential_id=f.factor_credential_id"
                " WHERE f.organization_id=%s AND f.flow_id=%s",
                (locator["organization"], locator["flow"]),
            ).fetchone()
            seed = open_factor(verifier_custody, locator["organization"], row["user_id"], row["mfa_factor_id"],
                               row["mfa_secret_encrypted"], row["mfa_key_ref"])
            encoded = base64.b32encode(seed).decode()
            canaries.extend((encoded.encode(), row["mfa_secret_encrypted"].hex().encode(),
                             base64.b64encode(row["mfa_secret_encrypted"])))
            return pyotp.TOTP(encoded)

        denied_inputs = [
            (enrollment, "install", {"digest": "00" * 32, "subject": {}}),
            (platform, "issue", {"value": {}}),
            (platform, "status", {"org": 1, "flow": str(uuid4())}),
            (password, "confirm_totp_and_activate_initial_admin", {"org": 1, "flow": str(uuid4()), "handle": "", "value": ""}),
            (mfa, "setup", {"org": 1, "flow": str(uuid4()), "handle": ""}),
            (mfa, "cleanup", {"org": 1, "flow": str(uuid4()), "handle": ""}),
            (mfa, "execute", {"org": 1, "flow": str(uuid4()), "handle": "", "value": "SELECT 1"}),
        ]
        for channel, operation, fields in denied_inputs:
            expect_denied(lambda: PrivateClient(channel).call(operation, **fields))

        main, cancelled, expired, faulted = [provision() for _ in range(4)]
        with gateway(channels, root, reports) as (origin, context, pid):
            require(pid not in {enroll_pid, platform_pid, password_pid, mfa_pid}, "HTTPS gateway shares a worker process")
            request = lambda endpoint, payload, **kw: post(origin, context, endpoint, payload, **kw)
            for record in (main, cancelled, expired, faulted):
                enroll(request, record)
            main_flow, challenge = issue(main)
            active_cookie = password_stage(request, main_flow, challenge)
        tls_port = int(origin.rsplit(":", 1)[1])

        # Restart the credential-free gateway after password proof. The committed flow remains in PostgreSQL.
        with gateway(channels, root, reports, tls_port=tls_port) as (origin, context, replacement_pid):
            require(replacement_pid != pid, "Gateway process did not restart")
            request = lambda endpoint, payload, **kw: post(origin, context, endpoint, payload, **kw)
            _, image = request("totp/setup", main_flow, cookie=active_cookie, expected=200)
            require(image.startswith(b"\x89PNG"), "Integrated gateway failed to deliver QR")
            request("totp/setup", main_flow, cookie=active_cookie, expected=403)
            code = readable_factor(main_flow).now()
            payload = dict(main_flow, code=code)
            # Two HTTP clients use the same proof. Exactly one gets committed success.
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as clients:
                attempts = list(clients.map(lambda _: request("totp/verify", payload, cookie=active_cookie, expected=None),
                                            range(2)))
            require(sorted(item[0] for item in attempts) == [204, 403], "More or fewer than one committed activation")
            success = next(item for item in attempts if item[0] == 204)
            require(success[2] == b"" and "Max-Age=0" in success[1]["Set-Cookie"], "Activation returned an access payload")
            snapshot = sql_snapshot(observer, main.organization_id)
            require(snapshot == {"active": 1, "receipts": 1, "sessions": 0, "refresh": 0, "access": 0, "commands": 0},
                    "Activation created unrelated session, access or gate state")
            original = observer.execute("SELECT user_id FROM faceaccess.app_user WHERE organization_id=%s AND is_active",
                                        (main.organization_id,)).fetchone()
            require(original["user_id"] == main.user_id, "A different subject was activated")
            status = control.call("status", org=main.organization_id, flow=main_flow["flow"])
            require(status["state"] == "ACTIVATED", "Committed confirmation could not be reconciled")
            absent(canaries, json.dumps(status).encode())
            for endpoint in ("/dashboard", "/activation/gate", "/activation/session"):
                probe = Request(origin + endpoint, b"{}", {
                    "Origin": origin, "Content-Type": "application/json", "X-FaceAccess-Activation": "1",
                    "Cookie": active_cookie,
                })
                try:
                    urlopen(probe, context=context, timeout=5).close()
                except HTTPError as error:
                    require(error.code == 404, "Activation gateway exposed a privileged route")
                    error.close()
                else:
                    raise AssertionError("Activation gateway exposed a privileged route")

            flow, challenge = issue(cancelled)
            stale = password_stage(request, flow, challenge)
            request("totp/setup", flow, cookie=stale, expected=200)
            code = readable_factor(flow).now()
            require(control.call("hold", flow=str(uuid4()), value=approval_payload(evidence(cancelled, "activation_hold"))),
                    "Protected hold did not close pending factor")
            request("totp/verify", dict(flow, code=code), cookie=stale, expected=403)
            require(mfa_control.call("cleanup", org=flow["organization"], flow=flow["flow"]) == "REVOKED",
                    "Held factor cleanup failed")

            flow, challenge = issue(expired)
            age_pending(observer, flow["organization"], flow["flow"])
            request("redeem", dict(flow, challenge=challenge), expected=403)
            require(control.call("expire", org=flow["organization"], flow=flow["flow"])["state"] == "EXPIRED",
                    "Known expired flow did not terminalize")

            provider.unavailable = True
            denied = evidence(faulted, "activation_issue")
            expect_denied(lambda: control.call("issue", value=approval_payload(denied)))
            provider.unavailable = False
            flow, challenge = issue(faulted)
            handle = password_stage(request, flow, challenge)
            request("totp/setup", flow, cookie=handle, expected=200)
            code = readable_factor(flow).now()
            observer.execute(
                "CREATE FUNCTION faceaccess.e2e_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$"
                " BEGIN RAISE EXCEPTION 'Synthetic receipt outage'; END $$"
            )
            observer.execute(
                "CREATE TRIGGER e2e_fail_audit BEFORE INSERT ON faceaccess.audit_log FOR EACH ROW"
                " WHEN (NEW.action='initial_admin_activated') EXECUTE FUNCTION faceaccess.e2e_fail_audit()"
            )
            try:
                request("totp/verify", dict(flow, code=code), cookie=handle, expected=503)
            finally:
                observer.execute("DROP TRIGGER e2e_fail_audit ON faceaccess.audit_log")
                observer.execute("DROP FUNCTION faceaccess.e2e_fail_audit()")
            require(not any(sql_snapshot(observer, faulted.organization_id).values()), "Audit outage committed activation")
            require(control.call("reconcile", flow=flow["flow"], value=approval_payload(evidence(faulted, "activation_cancel")))
                    == "CLOSED", "Protected cancellation did not reconcile failed outcome")
            request("totp/verify", dict(flow, code=code), cookie=handle, expected=403)
            require(mfa_control.call("cleanup", org=flow["organization"], flow=flow["flow"]) == "REVOKED",
                    "Failed flow factor not revoked")

            # Reissue needs independent approval, a new challenge and live custody.
            flow, challenge = issue(faulted)
            handle = password_stage(request, flow, challenge)
            service.terminate()
            service.join(5)
            request("totp/setup", flow, cookie=handle, expected=403)
            require(not any(sql_snapshot(observer, faulted.organization_id).values()), "Custody outage activated subject")

        audit = observer.execute(
            "SELECT metadata::text AS value FROM faceaccess.audit_log WHERE organization_id=ANY(%s)",
            ([r.organization_id for r in (main, cancelled, expired, faulted)],),
        ).fetchall()
        require(any(row["value"] for row in audit), "Audit scan did not cover actual receipts")
        canaries.extend(row["secret_hash"].encode() for row in observer.execute(
            "SELECT secret_hash FROM faceaccess.user_credential WHERE credential_type='PASSWORD'"
        ).fetchall())
        require(any(report["incidents"] for report in reports), "Gateway did not record sanitized failure")
        absent(canaries, json.dumps(reports).encode())
        absent(canaries, json.dumps(audit).encode())
        absent(canaries, (root / "postgres.log").read_bytes())
        for role in ("enrollment", "platform", "password", "mfa"):
            absent(canaries, (root / f"worker-{role}.log").read_bytes())
        print("43.7c passed: separated HTTPS/control/enrollment/verifier work, OTP replay and no session or gate state", flush=True)
        print("43.7c passed: gateway restart, hold/cancel/expiry, provider/audit failure, and log/audit redaction", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"43.7c assertion failed: {error}", file=sys.stderr)
        else:
            print(f"43.7c failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
