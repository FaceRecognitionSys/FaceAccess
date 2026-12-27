"""Focused 44.1 check. Consolidated negative and failure acceptance belongs to 44.2."""

import json
import multiprocessing as mp
import secrets
import ssl
import sys
import time
import traceback
from contextlib import ExitStack
from functools import partial
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

import psycopg
import pyotp
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.types.json import Jsonb

from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, api, connect, require, verify_target_environment
from activation_integration import TestAdmission, TestIdentity
from activation_runtime_integration import custody, process, provision, worker_options
from backend.activation_crypto import VerificationUnavailable, create_password_hash
from backend.activation_runtime import PrivateClient, SharedAdmission, receive, send, serve
from backend.administrator_auth import create_administrator_app
from backend.administrator_workers import run_login_worker
from backend.initial_admin_activation import ActivationDatabase, ActivationTransactionError, MFAActivation, PasswordActivation, PlatformActivation


def observed_worker(*args, **kwargs):
    # Preserve external generic denials while exposing SQLSTATE to this isolated harness.
    import backend.administrator_workers as module

    class ObservableDatabase(ActivationDatabase):
        def call(self, routine, *arguments):
            try:
                return super().call(routine, *arguments)
            except ActivationTransactionError as error:
                print(f"44.1 worker routine {routine} SQLSTATE {error.sqlstate}", flush=True)
                raise

    module.ActivationDatabase = ObservableDatabase
    run_login_worker(*args, **kwargs)


def start_worker(stack, port, role, limiter, *, proof=None, key_channel=None, entry=observed_worker):
    service, endpoint = mp.Pipe()
    coordinator, lease = mp.Pipe()
    thread = Thread(target=serve, args=(coordinator, limiter.bind(role, role)), daemon=True)
    thread.start()
    stack.callback(service.close)
    child = stack.enter_context(process(
        entry, (role, endpoint, lease, worker_options(port, role, "441")),
        dict(source="127.0.0.1", proof_channel=proof, custody_channel=key_channel),
    ))
    endpoint.close()
    lease.close()
    if proof is not None:
        proof.close()
    if key_channel is not None:
        key_channel.close()
    # Close the browser endpoint before the context stops the child.
    stack.callback(service.close)
    return service, child.pid


def gateway(channels, monitor, root):
    app = partial(create_administrator_app, password=PrivateClient(channels[0]),
                  mfa=PrivateClient(channels[1]), sessions=PrivateClient(channels[2]),
                  signing_key=Ed25519PrivateKey.generate())
    with tls_server(app, root, export_cert=True) as (origin, certificate):
        send(monitor, {"origin": origin, "certificate": certificate})
        receive(monitor)


def activate(port, subject, password, custody_fixture, *, finalize=True):
    def db(role):
        return ActivationDatabase(lambda: connect(port, SERVICE_LOGINS[role], "login_smoke_activation"), role)

    authority, admitted = TestIdentity(), TestAdmission()
    authority.evidence[subject.evidence] = subject
    platform = PlatformActivation(db("platform"), admitted, authority)
    password_worker = PasswordActivation(db("password"), admitted)
    mfa = MFAActivation(db("mfa"), admitted, custody_fixture, lambda: True)
    source = "verified-fixture-source"
    org = subject.organization_id
    flow = platform.issue(subject.evidence)
    require(flow is not None, "Step 43 issuance regressed on the 0010 prefix")
    handle = platform.redeem(source, org, flow, authority.delivery[flow])
    handle = password_worker.verify(source, org, flow, handle, password)
    factor = mfa.setup(source, org, flow, handle)
    require(factor is not None, "Step 43 factor setup regressed")
    otp = pyotp.TOTP(factor.seed_base32)
    if finalize:
        # Leave enough time for the previous counter to remain eligible in the DB transaction.
        remaining = 30 - time.time() % 30
        if remaining < 3:
            time.sleep(remaining + 0.1)
        counter = int(time.time()) // 30
        require(mfa.verify(source, org, flow, handle, otp.generate_otp(counter-1)), "Step 43 activation regressed")
    return otp


def post(origin, context, path, data, *, cookie=None, token=None, status, operator=False):
    headers = {"Origin": origin, "Content-Type": "application/json", "X-FaceAccess-Activation": "1"}
    if cookie:
        headers["Cookie"] = cookie
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request(origin+("/operator/" if operator else "/admin/")+path, json.dumps(data).encode(), headers)
    try:
        response = urlopen(request, context=context, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        payload = response.read()
        require(response.status == status, f"{path} expected {status}, got {response.status}")
        require(response.headers["Cache-Control"] == "no-store", "Missing protected cache policy")
        cookie_header = response.headers.get("Set-Cookie")
        if cookie_header:
            require(all(x in cookie_header for x in ("__Host-fa-admin-refresh=", "Secure", "HttpOnly", "SameSite=strict"))
                    and "Domain=" not in cookie_header, "Invalid refresh cookie scope")
        return json.loads(payload) if payload else None, cookie_header.split(";")[0] if cookie_header else None


def run(port, admin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected cluster login")
    SERVICE_LOGINS.update({role: f"fa_step43_{role}" for role in ("login_password", "login_mfa", "login_session")})
    with connect(port, admin, "login_smoke_observer", autocommit=True) as observer, ExitStack() as stack:
        target = observer.execute(
            "SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data"
        ).fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"], "Unexpected cluster")
        roles = observer.execute(
            """SELECT
                has_function_privilege('faceaccess_login_mfa',
                    'faceaccess_api.admin_login_password(bigint,text,uuid)','EXECUTE') AS password_read,
                has_function_privilege('faceaccess_login_password',
                    'faceaccess_api.finish_admin_login(bigint,jsonb,uuid,numeric,bigint,bytea)','EXECUTE') AS finalize,
                has_any_column_privilege('faceaccess_login_session','faceaccess.auth_session','SELECT,INSERT,UPDATE') AS table_access"""
        ).fetchone()
        require(not any(roles.values()), "Login service ACLs crossed trust boundaries")
        phrase = "Synthetic admin " + secrets.token_urlsafe(20)
        # Use the real custody provider wire representation in Step 43 and Step 44.
        from backend.activation_runtime import RemoteCustody

        custody_endpoint, _ = stack.enter_context(custody(AESGCM.generate_key(bit_length=256)))
        fixture = RemoteCustody(PrivateClient(custody_endpoint))
        # Transfer the custody endpoint only after the Step 43 fixture operations end.
        subjects = [provision(port, create_password_hash(phrase)) for _ in range(3)]
        factors = [activate(port, subject, phrase, fixture) for subject in subjects]
        require(observer.execute("SELECT count(*) AS n FROM faceaccess.auth_session").fetchone()["n"] == 0,
                "Step 43 created a session")
        org, attempted = subjects[0].organization_id, uuid4()
        with connect(port, SERVICE_LOGINS["login_password"], "login_smoke_lookup") as conn:
            row = api(conn, "admin_login_password", (org, "admin", attempted))
        require(row["admin_login_password"] is not None, "Activated administrator missing from lookup")
        binding = row["admin_login_password"]["binding"]
        with connect(port, SERVICE_LOGINS["login_mfa"], "login_smoke_unproved") as conn:
            unproved = api(conn, "admin_login_factor", (org, Jsonb(binding), attempted))
        require(unproved["admin_login_factor"] is None, "MFA accepted an attempt without independent password proof")
        print("44.1 passed: role ACLs, rejection of unproved MFA lookup and genuine Step 43 activation", flush=True)

        now = [time.monotonic()]
        limiter = SharedAdmission(monotonic=lambda: now[0])
        now[0] += 300
        peer_password, peer_mfa = mp.Pipe()
        password, password_pid = start_worker(stack, port, "login_password", limiter, proof=peer_password)
        mfa, mfa_pid = start_worker(stack, port, "login_mfa", limiter, proof=peer_mfa, key_channel=custody_endpoint)
        session, session_pid = start_worker(stack, port, "login_session", limiter)
        require(len({password_pid, mfa_pid, session_pid}) == 3, "Login workers are not separated")
        try:
            PrivateClient(mfa).call("stage", org=subjects[0].organization_id, attempt=str(uuid4()), binding={}, deadline=0)
        except VerificationUnavailable:
            pass
        else:
            raise AssertionError("Browser channel accepted a forged password proof")

        monitor, child = mp.Pipe()
        stack.callback(monitor.close)
        instance = stack.enter_context(process(gateway, ((password, mfa, session), child, Path(target["data"]).parent)))
        child.close()
        require(monitor.poll(12), "HTTPS test gateway did not start")
        info = receive(monitor)
        context = ssl.create_default_context(cadata=info["certificate"])
        request = partial(post, info["origin"], context)
        try:
            org = subjects[0].organization_id
            login = dict(organization=org, username="admin", password=phrase, code=factors[0].now())
            request("login", dict(login, password="Synthetic wrong"), status=403)
            login["code"] = factors[0].now()
            issued, cookie = request("login", login, status=200)
            require(issued["token_type"] == "Bearer" and cookie is not None, "Login failed to deliver credentials")
            token = issued["access_token"]
            request("probe", {"organization": org}, token=token, status=204)
            first, second, signature = token.split(".")
            changed = ("A" if signature[0] != "A" else "B") + signature[1:]
            request("probe", {"organization": org}, token=".".join((first, second, changed)), status=403)
            request("probe", {"organization": subjects[1].organization_id}, token=token, status=403)
            rotated, successor = request("refresh", {"organization": org}, cookie=cookie, status=200)
            require(successor != cookie, "Refresh did not rotate")
            request("refresh", {"organization": org}, cookie=cookie, status=403)
            request("probe", {"organization": org}, token=rotated["access_token"], status=403)
            request("refresh", {"organization": org}, cookie=successor, status=403)
            print("44.1 passed: isolated HTTPS MFA login, live JWT probe, cross-tenant denial and refresh replay revocation",
                  flush=True)

            org = subjects[1].organization_id
            issued, cookie = request("login", dict(organization=org, username="admin", password=phrase,
                                                   code=factors[1].now()), status=200)
            token = issued["access_token"]
            request("probe", {"organization": org}, token=token, status=204)
            request("logout", {"organization": org}, cookie=cookie, status=204)
            request("probe", {"organization": org}, token=token, status=403)
            org = subjects[2].organization_id
            issued, _ = request("login", dict(organization=org, username="admin", password=phrase,
                                              code=factors[2].now()), status=200)
            request("probe", {"organization": org}, token=issued["access_token"], status=204)
            # A real role/capability mutation must revoke existing privileged state.
            with observer.transaction():
                observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (org,))
                observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND capability_code='manage_users'", (org,))
            request("probe", {"organization": org}, token=issued["access_token"], status=403)
            revoked = observer.execute("SELECT revocation_reason FROM faceaccess.auth_session WHERE organization_id=%s",
                                       (org,)).fetchone()
            require(revoked["revocation_reason"] == "identity_changed", "Capability change did not revoke session")
            modes = observer.execute("SELECT count(*) AS n FROM faceaccess.auth_session"
                                     " WHERE authentication_method='PASSWORD_TOTP' AND mfa_verified_at IS NOT NULL").fetchone()
            require(modes["n"] == 3, "Unexpected login session issuance count")
            print("44.1 passed: logout and changed-capability enforcement, MFA session markers", flush=True)
        finally:
            send(monitor, {"stop": True})
            instance.join(8)
            require(instance.exitcode == 0, "Isolated gateway did not stop cleanly")


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"44.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"44.1 failed: database SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"44.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
