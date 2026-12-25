"""Focused Step 53.1 checks with synthetic users, protected HTTPS and actual mutual TLS."""

import json
import multiprocessing as mp
import socket
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import uuid4

import psycopg

from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import process, worker_options
from administrator_login_acceptance import audit_failure
from administrator_login_smoke import start_worker
from backend.activation_crypto import create_password_hash, new_token
from backend.activation_runtime import PrivateClient
from backend.device_tls import create_device_server
from backend.terminal_password import create_terminal_subject_app, run_terminal_subject_provider
from biometric_management_smoke import change, rows
from device_management_smoke import LocalCertificates, device_call
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture


def post(f, origin, context, path, body, expected, *, token=None):
    f.now[0] += 300
    headers = {"Content-Type": "application/json", "Origin": origin, "X-FaceAccess-Activation": "1"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    request = Request(origin+path, json.dumps(body).encode(), headers)
    try:
        response = urlopen(request, context=context, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        require(response.status == expected and response.headers["Cache-Control"] == "no-store",
                f"{path} expected {expected}, got {response.status}")
        payload = response.read()
        data = json.loads(payload) if payload else None
        if expected >= 400:
            require(data == {"status": "denied"}, "Terminal password error exposed details")
        return data


def start_subjects(f, port, identities, *, browser_clients=False):
    provider, peer = mp.Pipe()
    control, control_peer = mp.Pipe()
    f.stack.callback(provider.close)
    f.stack.callback(control.close)
    accounts = {name: (f.org, record["user_id"], create_password_hash(password))
                for name, (record, password) in identities.items()}
    server = f.stack.enter_context(process(run_terminal_subject_provider,
        (peer, control_peer, worker_options(port, "terminal_evidence", "531"), accounts)))
    peer.close()
    control_peer.close()
    setup, pid = start_worker(f.stack, port, "terminal_setup", f.limiter)
    require(server.pid != pid, "Subject and setup authorities shared a workload")
    if browser_clients:
        return dict(terminal_control=PrivateClient(control),terminal_provider=PrivateClient(provider),
                    terminal_lifecycle=PrivateClient(setup))
    origin, context = f.stack.enter_context(tls_server(partial(create_terminal_subject_app,
        provider=PrivateClient(provider), lifecycle=PrivateClient(setup)), f.root))
    return PrivateClient(control), partial(post, f, origin, context), server, setup


def start_terminal(f, port, *, access_decision=None, certs=None, verify_wrapper=None, facial_recognition=None, software_gate=None):
    terminal, pid = start_worker(f.stack, port, "terminal_verify", f.limiter)
    consumer, consumer_pid = start_worker(f.stack, port, "terminal_proof", f.limiter)
    require(pid != consumer_pid, "Proof consumer and verifier shared a workload")
    if certs is None:
        certs = LocalCertificates(Path(f.stack.enter_context(TemporaryDirectory(dir=f.root))))
    sock = f.stack.enter_context(socket.socket())
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    device_port = sock.getsockname()[1]
    verifier = PrivateClient(terminal)
    server = create_device_server(f.device_identity, port=device_port, certificate=certs.server,
                                  private_key=certs.server_key, client_ca=str(certs.ca_path), terminal=verifier if verify_wrapper is None else verify_wrapper(verifier),
                                  access_decision=access_decision, facial_recognition=facial_recognition, software_gate=software_gate)
    thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    def stop():
        server.should_exit = True
        thread.join(timeout=10)
        require(not thread.is_alive(), "Terminal TLS listener failed to stop")

    f.stack.callback(stop)
    deadline = time.monotonic()+8
    while not server.started and thread.is_alive() and time.monotonic()<deadline:
        time.sleep(.05)
    require(server.started, "Terminal TLS server unavailable")
    return certs, f"https://127.0.0.1:{device_port}", PrivateClient(consumer), terminal, consumer


def enroll_terminal(f, certs, origin, point, kind="TERMINAL"):
    terminal = change(f, "devices/register", 201, access_point_id=point, device_type=kind, name="Synthetic terminal")
    did = terminal["device_id"]
    context, fingerprint, cert_until = certs.client(f.org, did, include_expiry=True)
    grant = change(f, "devices/authorize-enrollment", 201, device_id=did, expected_revision=terminal["revision"], fingerprint=fingerprint)
    device_call(f, origin, context, "enroll", 204, {"enrollment_secret": grant["enrollment_secret"]})
    return SimpleNamespace(id=did, point=point, context=context, fingerprint=fingerprint, until=cert_until,
                           enrollment_secret=grant["enrollment_secret"])


def counts(f):
    return rows(f, """SELECT
        (SELECT count(*) FROM faceaccess.auth_session WHERE organization_id=%s) AS sessions,
        (SELECT count(*) FROM faceaccess.gate_command WHERE organization_id=%s) AS commands,
        (SELECT count(*) FROM faceaccess.access_log WHERE organization_id=%s) AS access_decisions""", f.org, f.org, f.org)[0]


def run(port, admin, *, acceptance=None):
    for role in ("terminal_setup", "terminal_evidence", "terminal_verify", "terminal_proof"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    with api_fixture(port, admin, facilities=True, devices=True, subscriptions=acceptance is not None,
                     permissions=acceptance is not None, biometrics=acceptance is not None) as f:
        visitor = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                         last_name="Terminal", username="terminal-visitor")
        uid = visitor["user_id"]
        subject_pass, password, wrong = ("Synthetic test " + new_token() for _ in range(3))
        identities = {"visitor": (visitor, subject_pass)}
        if acceptance is not None:
            identities["protected"] = ({"user_id": f.subject.user_id}, "Synthetic admin " + new_token())
            for name in ("visitor-next", "visitor-standby"):
                record = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                                last_name=name, username=name)
                identities[name] = (record, "Synthetic independent " + new_token())
        control, subject_http, provider, setup_channel = start_subjects(f, port, identities)
        certs, origin, consumer, verify_channel, proof_channel = start_terminal(f, port)
        before = counts(f)

        for role, statement in (
            ("terminal_setup", "SELECT secret_hash FROM faceaccess.user_credential"),
            ("terminal_verify", "SELECT * FROM faceaccess.auth_session"),
            ("terminal_proof", "SELECT faceaccess.set_tenant_context(1)"),
            ("terminal_evidence", "SELECT faceaccess_api.apply_terminal_password(1,1,NULL,NULL,'enroll',NULL)"),
            ("terminal_verify", "SET ROLE faceaccess_terminal_verify_owner"),
        ):
            permission_denied(port, role, statement)
        require(control.call("authenticate", account="visitor", password=wrong) is None, "Wrong independent credential verified")
        subject_token = control.call("authenticate", account="visitor", password=subject_pass)["token"]

        def evidence(operation):
            binding = dict(token=subject_token, action=operation)
            view = control.call("view", **binding)
            require(view["purpose"] == "TERMINAL_PASSWORD_" + operation.upper(), "Wrong confirmation purpose")
            require(control.call("confirm", **binding, challenge=view["challenge"], confirmed=False) is None,
                    "Implicit confirmation produced evidence")
            result = control.call("confirm", **binding, challenge=view["challenge"], confirmed=True)
            require(result is not None, "Subject provider did not issue evidence")
            return dict(request_id=str(uuid4()), evidence_id=result["evidence_id"])

        proof = evidence("enroll")
        enrollment = {**proof, "password": password}
        path = "/subjects/terminal-password/"
        subject_http(path+"enroll", enrollment, 403, token=f.token)
        subject_http(path+"revoke", proof, 403, token=subject_token)
        with audit_failure(f.observer, "term53_enrolled"):
            subject_http(path+"enroll", enrollment, 503, token=subject_token)
        require(not rows(f, "SELECT 1 FROM faceaccess.user_credential WHERE organization_id=%s AND user_id=%s", f.org, uid),
                "Failed enrollment audit left a credential")
        subject_http(path+"enroll", enrollment, 204, token=subject_token)
        subject_http(path+"enroll", {**enrollment, "request_id": str(uuid4())}, 403, token=subject_token)
        credential = rows(f, """SELECT credential_id,secret_hash FROM faceaccess.user_credential
            WHERE organization_id=%s AND user_id=%s AND credential_type='PASSWORD'""", f.org, uid)[0]

        site = change(f, "facilities/locations/create", 201, name="Terminal fixture", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Zone", description=None)
        point = change(f, "facilities/access-points/create", 201, zone_id=zone["zone_id"], name="Point", type="GATE")["access_point_id"]
        terminal = enroll_terminal(f, certs, origin, point)
        did, context, fingerprint, cert_until = terminal.id, terminal.context, terminal.fingerprint, terminal.until
        require(device_call(f, origin, context, "identity", 200, {})["access_point_id"] == point, "Step 51 binding regressed")

        def verify(status, phrase=password, username="terminal-visitor", **extra):
            payload = {"request_id": str(uuid4()), "username": username, "password": phrase, **extra}
            return post(f, origin, context, "/device/password/verify", payload, status)

        try:
            post(f, origin, certs.context(), "/device/password/verify",
                 dict(request_id=str(uuid4()), username="terminal-visitor", password=password), 403)
        except (URLError, OSError):
            pass
        else:
            raise AssertionError("Verification did not require a TLS client certificate")
        verify(422, organization=f.org)
        verify(403, username="unknown")
        for _ in range(5):
            verify(403, wrong)
        state = rows(f, """SELECT failed_attempts,locked_until>clock_timestamp() AS locked
            FROM faceaccess.user_credential WHERE credential_id=%s""", credential["credential_id"])[0]
        require(state == {"failed_attempts": 5, "locked": True}, "Failed attempts did not install credential cooldown")
        verify(403)
        f.observer.execute("UPDATE faceaccess.user_credential SET locked_until=clock_timestamp()-interval '1 second' WHERE credential_id=%s",
                           (credential["credential_id"],))
        f.observer.execute("""INSERT INTO faceaccess.biometric_consent(organization_id,user_id,policy_version,
            policy_document_hash,purpose,collection_method,withdrawn_at)
            VALUES(%s,%s,'synthetic',decode(repeat('00',32),'hex'),'FACE_ENTRY','TEST',statement_timestamp())""", (f.org, uid))
        request_id = str(uuid4())
        verified = verify(200, request_id=request_id)
        require(set(verified) == {"status","attempt_id","expires_at"} and verified["status"] == "verified",
                "Verification returned authority or leaked identity")
        verify(403, request_id=request_id)
        provenance = dict(org=f.org, device=did, fingerprint=fingerprint, certificate_expiry=cert_until,
                          attempt_id=verified["attempt_id"], point=point, request_id=request_id)
        require(consumer.call("consume", **dict(provenance, point=point+1)) is None, "Wrong-point proof was consumed")
        consumed = consumer.call("consume", **provenance)
        require(consumed["user_id"] == uid and consumed["credential_id"] == credential["credential_id"],
                "Proof did not retain exact authentication provenance")
        require(consumer.call("consume", **provenance) is None, "Proof replay succeeded")

        fresh_request, attempt = uuid4(), uuid4()
        revoke = evidence("revoke")
        binding = (f.org, did, bytes.fromhex(fingerprint), datetime.fromisoformat(cert_until))
        with connect(port, SERVICE_LOGINS["terminal_verify"], "term531_verify") as leader, ThreadPoolExecutor() as pool:
            begun = api(leader, "begin_terminal_password", (*binding, fresh_request, attempt, "terminal-visitor"))
            require(begun["begin_terminal_password"] is not None, "Competing attempt failed to begin")
            leader.commit()
            recorded = api(leader, "finish_terminal_password", (*binding, attempt, True))["finish_terminal_password"]
            require(recorded is not None and recorded["status"] == "verified", "Competing verification failed to stage")
            follower = pool.submit(subject_http, path+"revoke", revoke, 204, token=subject_token)
            try:
                deadline = time.monotonic()+3
                while not rows(f, """SELECT EXISTS (SELECT FROM pg_stat_activity
                    WHERE application_name='runtime_terminal_setup_441' AND wait_event='advisory'
                    AND %s=ANY(pg_blocking_pids(pid))) AS waiting""", leader.info.backend_pid)[0]["waiting"]:
                    require(time.monotonic()<deadline, "Revocation did not wait on terminal verification")
                    time.sleep(.02)
                leader.commit()
            finally:
                leader.rollback()
            follower.result(timeout=8)
        require(consumer.call("consume", **dict(provenance, attempt_id=str(attempt), request_id=str(fresh_request))) is None,
                "Revoked credential supplied a live proof")
        subject_http(path+"revoke", revoke, 403, token=subject_token)
        subject_http(path+"enroll", {**evidence("enroll"), "password": password}, 403, token=subject_token)
        verify(403)
        require(counts(f) == before, "Password authentication created a session, gate command or access decision")
        require(rows(f, """SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS rls
            FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' AND relname<>'schema_migrations'""")
            == [{"n": 23,"rls": True}], "Application table or RLS baseline changed")
        evidence_rows = rows(f, "SELECT action,metadata FROM faceaccess.audit_log WHERE organization_id=%s", f.org)
        absent((subject_token, subject_pass, password, wrong, credential["secret_hash"], terminal.enrollment_secret),
               json.dumps(evidence_rows)+(f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
        print("53.1 passed: subject enrollment, Argon2id, mutual TLS, cooldown, replay, private proof, "
              "observed revocation wait, separate roles, rollback and redaction", flush=True)
        if acceptance is not None:
            acceptance(f, SimpleNamespace(
                identities=identities, control=control, subject_http=subject_http, certs=certs, origin=origin,
                consumer=consumer, provider=provider, setup_channel=setup_channel, verify_channel=verify_channel,
                proof_channel=proof_channel, zone=zone, point=point, before=before, terminal=terminal,
            ))


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"53.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"53.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"53.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
