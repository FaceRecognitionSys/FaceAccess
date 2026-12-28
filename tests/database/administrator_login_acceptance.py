"""Consolidated Step 44.2 acceptance on the disposable PostgreSQL harness."""

import json
import multiprocessing as mp
import secrets
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from decimal import Decimal
from functools import partial
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.types.json import Jsonb

from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, api, connect, require, verify_target_environment
from activation_end_to_end import absent
from activation_runtime_integration import change_db, custody
from administrator_login_smoke import activate, observed_worker, post, provision, start_worker
from backend.activation_crypto import VerificationUnavailable, create_password_hash, new_token, verify_password
from backend.activation_runtime import PrivateClient, RemoteCustody, SharedAdmission
from backend.administrator_auth import AdminTokens, create_administrator_app
from backend.administrator_workers import _OneLogin, refresh_digest


class Fixture:
    def __init__(self, port, observer, phrase):
        self.port, self.observer, self.phrase = port, observer, phrase

    def call(self, role, routine, *args):
        with connect(self.port, SERVICE_LOGINS[role], "accept44_" + role) as conn:
            return api(conn, routine, args)[routine]

    def proof(self, org):
        attempt = uuid4()
        row = self.call("login_password", "admin_login_password", org, "admin", attempt)
        require(row is not None and verify_password(row["phc"], self.phrase, row["binding"]["profile"]),
                "Eligible password projection failed")
        deadline = Decimal(str(row["deadline"]))
        binding = self.call("login_password", "admin_login_password_passed", org, Jsonb(row["binding"]), attempt, deadline)
        require(binding is not None, "Password proof failed")
        return binding, attempt, deadline

    def claim(self, org, proof):
        return self.call("login_mfa", "admin_login_factor", org, Jsonb(proof[0]), proof[1])

    def finish(self, org, proof, counter, digest=None):
        return self.call("login_mfa", "finish_admin_login", org, Jsonb(proof[0]), proof[1], proof[2], counter,
                         digest if digest is not None else secrets.token_bytes(32))

    def session(self, operation, org, sid=None, uid=None, old=None, new=None):
        return self.call("login_session", "admin_session_action", operation, org, sid, uid, old, new)

    def snapshot(self, org):
        return self.observer.execute("""SELECT
            (SELECT mfa_last_counter FROM faceaccess.user_credential WHERE organization_id=%s AND credential_type='TOTP') AS counter,
            (SELECT count(*) FROM faceaccess.auth_session WHERE organization_id=%s) AS sessions,
            (SELECT count(*) FROM faceaccess.auth_refresh_token WHERE organization_id=%s) AS tokens,
            (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=%s AND action='admin_login_succeeded') AS receipts
            """, (org, org, org, org)).fetchone()

    def race(self, org, *calls, before_release=None, application_pattern="accept44_login_%"):
        # Wait for both independent authenticated transactions at the real tenant lock.
        with ThreadPoolExecutor(max_workers=len(calls)) as pool:
            with self.observer.transaction():
                self.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (org,))
                futures = [pool.submit(call) for call in calls]
                end = time.monotonic() + 3
                while True:
                    self.observer.execute("SELECT pg_stat_clear_snapshot()")
                    count = self.observer.execute("""SELECT count(*) AS n FROM pg_stat_activity
                        WHERE application_name LIKE %s AND wait_event='advisory'""", (application_pattern,)).fetchone()["n"]
                    if count == len(calls):
                        break
                    require(time.monotonic() < end, "Concurrent authenticated transactions did not block on tenant lock")
                    time.sleep(.02)
                if before_release is not None:
                    before_release()
            return [future.result(timeout=8) for future in futures]


def proof_checks(f, org, other, inactive):
    for tenant, name in ((org, "unknown"), (inactive, "admin"), (2**62, "admin")):
        require(f.call("login_password", "admin_login_password", tenant, name, uuid4()) is None,
                "Ineligible lookup returned credential")
    proof = f.proof(org)
    binding, attempt, deadline = proof
    wrong = (dict(binding, factor_id=binding["factor_id"]+1), attempt, deadline)
    for tenant, candidate in ((other, proof), (org, wrong), (org, (binding, uuid4(), deadline)),
                              (org, (dict(binding, password_id=binding["password_id"]+1), attempt, deadline)),
                              (org, (dict(binding, role=binding["role"]+1), attempt, deadline)),
                              (org, (dict(binding, user=binding["user"]+1), attempt, deadline))):
        require(f.claim(tenant, candidate) is None, "Substituted proof was accepted")
    require(f.finish(org, proof, int(time.time())//30) is None, "Unclaimed MFA proof minted session")
    require(f.call("login_password", "admin_login_password_passed", org, Jsonb(binding), attempt, deadline) is None,
            "Password receipt replay succeeded")
    require(f.call("login_password", "admin_login_password_passed", org, Jsonb(binding), uuid4(), Decimal(0)) is None,
            "Expired password result succeeded")
    claims = f.race(org, lambda: f.claim(org, proof), lambda: f.claim(org, proof))
    require(sum(item is not None for item in claims) == 1, "Concurrent MFA claims did not have one winner")
    before = f.snapshot(org)
    counter = int(time.time())//30
    for bad in ((binding, attempt, Decimal(0)), wrong, (binding, uuid4(), deadline)):
        require(f.finish(org, bad, counter) is None, "Invalid final proof minted session")
    for bad_counter in (counter+1, counter-2, -1, before["counter"]):
        require(f.finish(org, proof, bad_counter) is None, "Invalid TOTP counter minted session")
    require(f.snapshot(org) == before, "Denied proofs changed session or counter state")
    # Roll back an otherwise successful finish, then race a new transaction for the same proof.
    with connect(f.port, SERVICE_LOGINS["login_mfa"], "accept44_rollback") as conn:
        result = api(conn, "finish_admin_login", (org, Jsonb(binding), attempt, deadline, counter, secrets.token_bytes(32)))
        require(result["finish_admin_login"] is not None, "Rollback fixture could not reach successful finish")
        conn.rollback()
    require(f.snapshot(org) == before, "Rollback left durable session, counter or receipt")
    old = secrets.token_bytes(32)
    results = f.race(org, lambda: f.finish(org, proof, counter, old), lambda: f.finish(org, proof, counter, old))
    require(sum(item is not None for item in results) == 1, "Concurrent MFA result did not have one winner")
    session = next(item for item in results if item is not None)
    require(f.finish(org, proof, counter) is None, "Consumed MFA result replay succeeded")
    require(f.session("probe", other, session["sid"], session["user"]) is None, "Cross-tenant session probe succeeded")
    require(f.session("refresh", other, old=old, new=secrets.token_bytes(32)) is None, "Cross-tenant refresh succeeded")
    new = [secrets.token_bytes(32), secrets.token_bytes(32)]
    results = f.race(org, *(lambda digest=digest: f.session("refresh", org, old=old, new=digest) for digest in new))
    require(sum(item is not None for item in results) == 1, "Concurrent refresh did not have one winner")
    require(f.session("probe", org, session["sid"], session["user"]) is None, "Replay did not revoke live session")
    rows = f.observer.execute("SELECT consumed_at,revoked_at FROM faceaccess.auth_refresh_token WHERE organization_id=%s", (org,)).fetchall()
    require(len(rows) == 2 and all(row["revoked_at"] for row in rows), "Refresh family was not fully revoked")
    for digest in (old, *new):
        require(f.session("refresh", org, old=digest, new=secrets.token_bytes(32)) is None, "Revoked token reused")
    print("44.2 passed: scoped lookup, proof binding, counter denial, rollback, concurrent claim/result/refresh and family revocation", flush=True)


def stale_proof(f, org):
    proof = f.proof(org)
    require(f.claim(org, proof) is not None, "Stale proof fixture failed")
    before = f.snapshot(org)
    f.observer.execute("UPDATE faceaccess.app_user SET is_active=false WHERE organization_id=%s", (org,))
    f.observer.execute("UPDATE faceaccess.app_user SET is_active=true WHERE organization_id=%s", (org,))
    require(f.finish(org, proof, int(time.time())//30) is None and f.snapshot(org) == before,
            "Old proof survived account version change")
    # Private request-local slot checks, including expiration, without sleeping 30 seconds.
    slot = _OneLogin()
    with patch("backend.administrator_workers.monotonic", return_value=100):
        require(slot.stage("stage", attempt=str(proof[1]), org=org, binding=proof[0], deadline=proof[2]), "Slot staging failed")
        require(slot.take(uuid4(), org) is None and slot.take(proof[1], org+1) is None, "Slot substitution accepted")
    with patch("backend.administrator_workers.monotonic", return_value=130):
        require(slot.take(proof[1], org) is None, "Expired private proof accepted")


def expiry_under_lock(f, org, credential_type):
    f.observer.execute("UPDATE faceaccess.user_credential SET expires_at=clock_timestamp()+interval '2 seconds' "
                       "WHERE organization_id=%s AND credential_type=%s", (org, credential_type))

    def wait_until_expired():
        while not f.observer.execute("SELECT expires_at <= clock_timestamp() AS expired FROM faceaccess.user_credential "
                                     "WHERE organization_id=%s AND credential_type=%s", (org, credential_type)).fetchone()["expired"]:
            time.sleep(.02)

    try:
        results = f.race(org, lambda: f.call("login_password", "admin_login_password", org, "admin", uuid4()),
                         before_release=wait_until_expired)
        require(results == [None], "Credential expiring during tenant lock wait remained eligible")
    finally:
        f.observer.execute("UPDATE faceaccess.user_credential SET expires_at=NULL WHERE organization_id=%s AND credential_type=%s", (org, credential_type))


def service_permissions(port, observer):
    relations = observer.execute("""SELECT count(*) AS n, bool_and(relrowsecurity AND relforcerowsecurity) AS forced
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='faceaccess' AND relkind='r' AND relname<>'schema_migrations'""").fetchone()
    require(relations == {"n": 23, "forced": True}, "Application table count or forced RLS changed")
    for role, routine, args in (
        ("login_mfa", "admin_login_password", (1, "admin", uuid4())),
        ("login_password", "admin_login_factor", (1, Jsonb({}), uuid4())),
        ("login_session", "admin_login_password", (1, "admin", uuid4())),
        ("password", "admin_login_password", (1, "admin", uuid4())),
    ):
        with connect(port, SERVICE_LOGINS[role], "accept44_acl") as conn:
            try:
                api(conn, routine, args)
            except psycopg.errors.InsufficientPrivilege:
                conn.rollback()
            else:
                raise AssertionError("Unauthorized verifier routine call succeeded")
            try:
                conn.execute("SELECT secret_hash,mfa_secret_encrypted FROM faceaccess.user_credential")
            except psycopg.errors.InsufficientPrivilege:
                conn.rollback()
            else:
                raise AssertionError("Service received unrestricted credential secrets")


def logged_worker(path, *args, **kwargs):
    with Path(path).open("w", encoding="utf-8", buffering=1) as log, redirect_stdout(log), redirect_stderr(log):
        observed_worker(*args, **kwargs)


@contextmanager
def audit_failure(observer, action):
    # Test-only fault injection on the verified disposable cluster.
    observer.execute("""CREATE FUNCTION faceaccess.test_44_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'Injected audit outage'; END; $$""")
    from psycopg import sql
    observer.execute(sql.SQL("CREATE TRIGGER test_44_fail_audit BEFORE INSERT ON faceaccess.audit_log FOR EACH ROW "
                             "WHEN (NEW.action = {}) EXECUTE FUNCTION faceaccess.test_44_fail_audit()").format(sql.Literal(action)))
    try:
        yield
    finally:
        observer.execute("DROP TRIGGER test_44_fail_audit ON faceaccess.audit_log")
        observer.execute("DROP FUNCTION faceaccess.test_44_fail_audit()")


def verify_time_edges(key, org):
    from datetime import datetime, timezone
    from backend.operator_access import OperatorTokens

    admin, operator = AdminTokens(key), OperatorTokens(key)
    for offset in (-1, 0, 1):
        slot, attempt = _OneLogin(), uuid4()
        with patch("backend.administrator_workers.monotonic", return_value=100):
            require(slot.stage("stage", attempt=str(attempt), org=org, binding={"org": org}, deadline=999),
                    "Proof not staged")
        with patch("backend.administrator_workers.monotonic", return_value=130 + offset / 1000):
            require((slot.take(attempt, org) is not None) == (offset < 0)
                    and slot.take(attempt, org) is None, "Private proof boundary or replay failed")
        for issuer, other in ((admin, operator), (operator, admin)):
            session = dict(user=1, sid=2, org=org, iat=1000, exp=1300)
            bearer = "Bearer " + issuer.issue(session)
            with patch("jwt.api_jwt.datetime") as clock:
                clock.now.return_value = datetime.fromtimestamp(1300 + offset / 1000, timezone.utc)
                expected = (2, 1) if offset < 0 else None
                require(issuer.validate(bearer, org) == expected and other.validate(bearer, org) is None,
                        "JWT deadline or audience mismatch")
    for issuer in (admin, operator):
        try:
            issuer.issue(dict(session, exp=1301))
        except VerificationUnavailable:
            continue
        raise AssertionError("Overlong token issued")


def committed_order(f, port, org, token, cookie, control, first):
    fixture = Fixture(port, f.observer, f.phrase)
    signer = AdminTokens(f.clients["signing_key"])
    sid, uid = signer.validate("Bearer " + token, org)
    successor = new_token()
    old = refresh_digest(org, cookie.split("=", 1)[1])
    new = refresh_digest(org, successor)
    second = "logout" if first == "refresh" else "refresh"
    f.call("probe", 204, organization=org, bearer=token)
    with ThreadPoolExecutor(max_workers=1) as executor:
        with connect(port, SERVICE_LOGINS["login_session"], "race150_first") as holder:
            result = api(holder, "admin_session_action",
                         (first, org, None, None, old, new if first == "refresh" else None))["admin_session_action"]
            waiting = executor.submit(fixture.session, second, org, old=old, new=new if second == "refresh" else None)
            deadline = time.monotonic() + 3
            while not f.observer.execute("""SELECT 1 FROM pg_stat_activity
                     WHERE application_name='accept44_login_session' AND wait_event='advisory'
                     AND %s=ANY(pg_blocking_pids(pid))""", (holder.info.backend_pid,)).fetchone():
                require(time.monotonic() < deadline, "Race did not wait behind first authenticated transaction")
                time.sleep(.01)
        require(waiting.result(timeout=7) is None, "Waiting operation issued unexpected authority")
    rotated = first == "refresh"
    require((result is not None) == rotated, "First commit did not respect rotation order")
    if rotated:
        require(result["sid"] == sid and result["user"] == uid, "Rotation escaped family")
        f.call("probe", 403, organization=org, bearer=signer.issue(result))
    f.call("probe", 403, organization=org, bearer=token)
    for value in (cookie, "__Host-fa-admin-refresh=" + successor):
        f.now[0] += 300
        denied, _ = f.request("refresh", {"organization": org}, cookie=value, status=403)
        require(denied == {"status": "denied"}, "Replay feedback was not generic")
    f.call("probe", 204, organization=org, bearer=control)
    tokens = f.observer.execute("""SELECT count(*) AS total, count(consumed_at) AS used,
        count(revoked_at) AS revoked FROM faceaccess.auth_refresh_token WHERE organization_id=%s AND session_id=%s""",
        (org, sid)).fetchone()
    require(tokens == dict(total=1+rotated, used=int(rotated), revoked=1+rotated), "Family history mismatch")
    audit = f.observer.execute("""SELECT action, count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s
        AND action IN ('admin_login_succeeded','admin_session_refreshed','admin_session_revoked')
        AND outcome='SUCCESS' GROUP BY action""", (org,)).fetchall()
    expected = {"admin_login_succeeded": 2, "admin_session_revoked": 1}
    if rotated:
        expected["admin_session_refreshed"] = 1
    require({row["action"]: row["n"] for row in audit} == expected, "Incorrect session receipts")
    require(not f.observer.execute("""SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s
        AND action IN ('admin_login_succeeded','admin_session_refreshed','admin_session_revoked')
        AND metadata <> '{}'::jsonb""", (org,)).fetchone(), "Sensitive session metadata")
    print(f"150 passed: committed {first} before {second}, observed blocking, replay denied, control active", flush=True)


def verify_authentication(port, admin):
    from history_smoke import window
    from user_management_api_smoke import api_fixture

    with api_fixture(port, admin, operator=True, history=True, login=False, second_login=True) as f:
        verify_time_edges(f.clients["signing_key"], f.org)
        tenants = ((f.org, f.otp), (f.foreign.organization_id, f.second_otp))

        def login(org, otp, counter):
            f.now[0] += 300
            body = dict(organization=org, username="admin", password=f.phrase, code=otp.generate_otp(counter))
            data, cookie = f.request("login", body, status=200)
            return data["access_token"], cookie

        counter = int(time.time()) // 30
        families = [login(org, otp, counter) for org, otp in tenants]
        op = f.operators[0]
        credentials = dict(organization=f.org, username=op.username, password=op.password, code=op.otp.now())
        data, cookie = post(f.origin, f.context, "login", credentials, status=200, operator=True)
        require(not cookie, "Operator received refresh authority")
        token = data["access_token"]
        report = dict(organization=f.org, **window())
        for bearer, status in ((token, 200), (families[0][0], 403)):
            f.now[0] += 300
            body, _ = post(f.origin, f.context, "access-history/list", report, token=bearer, status=status, operator=True)
            require(body == ({"items": [], "next_cursor": None} if status == 200 else {"status": "denied"}),
                    "Operator projection mismatch")
        f.call("probe", 403, bearer=token)
        f.call("users/list", 403, bearer=token)
        def issued():
            return f.observer.execute("""SELECT
                (SELECT count(*) FROM faceaccess.auth_session WHERE organization_id=%s) AS sessions,
                (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=%s AND action='op120_issued')
                AS receipts""", (f.org, f.org)).fetchone()

        before = issued()
        require(before["receipts"] == 1, "Missing operator issuance receipt")
        f.now[0] += 300
        replay, _ = post(f.origin, f.context, "login", credentials, status=403, operator=True)
        require(replay == {"status": "denied"} and issued() == before,
                "Operator replay issued authority")
        # Wait for a fresh real TOTP period. Never reset the database replay watermark.
        time.sleep(max(0, (counter + 1) * 30 + .15 - time.time()))
        for (org, otp), (token, cookie), first in zip(tenants, families, ("logout", "refresh")):
            control, _ = login(org, otp, int(time.time()) // 30)
            committed_order(f, port, org, token, cookie, control, first)
        print("150 passed: nine deadline edges, lifetime caps, audience separation and operator replay", flush=True)


def run(port, admin, pg_bin):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected disposable owner")
    SERVICE_LOGINS.update({role: f"fa_step43_{role}" for role in ("login_password", "login_mfa", "login_session")})
    with ExitStack() as stack:
        observer = stack.enter_context(connect(port, admin, "accept44_observer", autocommit=True))
        target = observer.execute("SELECT current_setting('server_version_num') AS version,current_setting('data_directory') AS data").fetchone()
        require(target["version"] == "170012" and "faceaccess-pg-test-" in target["data"], "Unexpected database target")
        root = Path(target["data"]).parent
        for statement in ("ALTER SYSTEM SET log_parameter_max_length TO 0", "ALTER SYSTEM SET log_parameter_max_length_on_error TO 0",
                          "ALTER SYSTEM SET log_min_error_statement TO 'panic'", "ALTER SYSTEM SET log_error_verbosity TO 'terse'"):
            observer.execute(statement)
        observer.execute("SELECT pg_reload_conf()")
        phrase = "Synthetic acceptance " + secrets.token_urlsafe(20)
        phc = create_password_hash(phrase)
        endpoint, provider = stack.enter_context(custody(AESGCM.generate_key(bit_length=256)))
        fixture = RemoteCustody(PrivateClient(endpoint))
        subjects = [provision(port, phc) for _ in range(11)]
        factors = [activate(port, subject, phrase, fixture) for subject in subjects[:-1]]
        pending_factor = activate(port, subjects[-1], phrase, fixture, finalize=False)
        orgs = [subject.organization_id for subject in subjects]
        require(observer.execute("SELECT count(*) AS n FROM faceaccess.auth_session").fetchone()["n"] == 0,
                "Step 43 unexpectedly created sessions")
        f = Fixture(port, observer, phrase)
        service_permissions(port, observer)
        proof_checks(f, orgs[0], orgs[1], orgs[-1])
        stale_proof(f, orgs[1])
        expiry_under_lock(f, orgs[1], "PASSWORD")
        expiry_under_lock(f, orgs[1], "TOTP")
        print("44.2 passed: service ACLs, 23 forced-RLS tables, stale and expired credentials/proofs", flush=True)
        expired = f.proof(orgs[9])
        require(f.claim(orgs[9], expired) is not None, "Expiring proof fixture did not claim")
        # Actual HTTPS with real independent workers, existing custody and shared admission.
        now = [time.monotonic()+300]
        limiter = SharedAdmission(monotonic=lambda: now[0])
        now[0] += 300
        peer_password, peer_mfa = mp.Pipe()
        logs = [root / f"accept44-worker-{index}.log" for index in range(3)]
        password, ppid = start_worker(stack, port, "login_password", limiter, proof=peer_password, entry=partial(logged_worker, logs[0]))
        mfa, mpid = start_worker(stack, port, "login_mfa", limiter, proof=peer_mfa, key_channel=endpoint, entry=partial(logged_worker, logs[1]))
        sessions, spid = start_worker(stack, port, "login_session", limiter, entry=partial(logged_worker, logs[2]))
        require(len({ppid, mpid, spid}) == 3, "Worker isolation failed")
        try:
            PrivateClient(mfa).call("stage", org=orgs[1], attempt=str(uuid4()), binding={}, deadline=0)
        except VerificationUnavailable:
            pass
        else:
            raise AssertionError("Browser channel forged private proof")
        signer = Ed25519PrivateKey.generate()
        build = partial(create_administrator_app, password=PrivateClient(password), mfa=PrivateClient(mfa),
                        sessions=PrivateClient(sessions), signing_key=signer)
        origin, context = stack.enter_context(tls_server(build, root))
        request = partial(post, origin, context)
        pii = "Synthetic-person-" + secrets.token_hex(12)
        observer.execute("UPDATE faceaccess.app_user SET first_name=%s WHERE organization_id=%s", (pii, orgs[2]))
        canaries = [phrase, phc, pii, pending_factor.secret, *(factor.secret for factor in factors)]
        login_codes = {}

        def login(index, status=200, **changes):
            now[0] += 300
            data = dict(organization=orgs[index], username="admin", password=phrase, code=factors[index].now())
            payload, cookie = request("login", dict(data, **changes), status=status)
            if status == 200:
                token = payload["access_token"]
                require(cookie and token, "Successful login missing tokens")
                canaries.extend((token, cookie.split("=", 1)[1]))
                login_codes[index] = data["code"]
                return token, cookie
            require(payload == {"status": "denied"} and cookie is None, "Failed login delivered credentials or details")

        # Independent HTTP worker checks and protected JWT checks.
        login(2, 403, organization=orgs[-1])
        login(2, 403, username="unknown")
        login(2, 403, password="Incorrect synthetic password")
        wrong_code = next(f"{candidate:06d}" for candidate in range(10) if f"{candidate:06d}" not in
                          {factors[2].generate_otp(int(time.time())//30+offset) for offset in (-1, 0, 1)})
        login(2, 403, code=wrong_code)
        token, cookie = login(2)
        org = orgs[2]
        claims = jwt.decode(token, options={"verify_signature": False})
        header = {"typ": "faceaccess-admin+jwt"}
        request("probe", {"organization": org}, token=token, status=204)
        for change in (dict(aud="wrong"), dict(iss="wrong"), dict(exp=int(time.time())-1), dict(iat=int(time.time())+60),
                       dict(org=orgs[3]), dict(sub=str(int(claims["sub"])+1)), dict(sid=str(int(claims["sid"])+1)),
                       dict(exp=claims["iat"]+301)):
            altered = jwt.encode(dict(claims, **change), signer, algorithm="EdDSA", headers=header)
            request("probe", {"organization": org}, token=altered, status=403)
        for altered in (jwt.encode(claims, signer, algorithm="EdDSA", headers={"typ": "wrong"}),
                        jwt.encode(claims, secrets.token_bytes(32), algorithm="HS256"),
                        jwt.encode(claims, Ed25519PrivateKey.generate(), algorithm="EdDSA", headers=header)):
            request("probe", {"organization": org}, token=altered, status=403)
        request("probe", {"organization": orgs[3]}, token=token, status=403)
        login(2, 403, code=login_codes[2])
        # Exhaust the shared source budget using the existing coordinator, then exercise the real password worker.
        admission = limiter.bind("login_session", "accept44_admission_fixture")
        while admission("reserve", stage="session", source="127.0.0.1", organization=org):
            admission("release")
        before = f.snapshot(org)
        request("login", {"organization": org, "username": "admin", "password": phrase,
                          "code": factors[2].now()}, status=403)
        require(f.snapshot(org) == before, "Denied shared admission changed credential/session state")
        now[0] += 300
        request("refresh", {"organization": org}, cookie="__Host-fa-admin-refresh=malformed", status=403)
        _, cleared = request("logout", {"organization": org}, cookie="__Host-fa-admin-refresh=malformed", status=204)
        require(cleared in ('__Host-fa-admin-refresh=""', '__Host-fa-admin-refresh='), "Malformed logout cookie was not cleared")
        # A committed refresh whose response is lost leaves only a consumed predecessor.
        old = refresh_digest(org, cookie.split("=", 1)[1])
        with audit_failure(observer, "admin_session_refreshed"):
            request("refresh", {"organization": org}, cookie=cookie, status=503)
        require(observer.execute("SELECT consumed_at FROM faceaccess.auth_refresh_token WHERE organization_id=%s", (org,)).fetchone()["consumed_at"] is None,
                "Failed refresh audit consumed predecessor")
        require(f.session("refresh", org, old=old, new=refresh_digest(org, new_token())) is not None, "Lost-response fixture failed")
        request("refresh", {"organization": org}, cookie=cookie, status=403)
        request("probe", {"organization": org}, token=token, status=403)
        print("44.2 passed: HTTPS credential denials, JWT claims/signature/scope, refresh audit rollback and lost response", flush=True)

        # Live lifecycle revocation and expiry tests use one genuine login per tenant.
        for index, mutation in (
            (3, "UPDATE faceaccess.app_user SET is_active=false WHERE organization_id=%s"),
            (4, "UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp() WHERE organization_id=%s AND credential_type='PASSWORD'"),
            (5, "DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND capability_code='view_audit_logs'"),
            (7, "UPDATE faceaccess.app_user u SET role_id=(SELECT min(r.role_id) FROM faceaccess.role r WHERE r.organization_id=u.organization_id AND r.name<>'Administrator') WHERE u.organization_id=%s"),
            (8, "UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp() WHERE organization_id=%s AND credential_type='TOTP'"),
        ):
            token, cookie = login(index)
            org = orgs[index]
            live = jwt.decode(token, options={"verify_signature": False})
            result = f.race(org, lambda: f.session("probe", org, int(live["sid"]), int(live["sub"])),
                            before_release=lambda: observer.execute(mutation, (org,)))
            require(result == [None], "Protected request ignored concurrent identity change")
            request("probe", {"organization": org}, token=token, status=403)
            request("refresh", {"organization": org}, cookie=cookie, status=403)
            require(observer.execute("SELECT revocation_reason FROM faceaccess.auth_session WHERE organization_id=%s", (org,)).fetchone()["revocation_reason"] == "identity_changed",
                    "Lifecycle mutation did not revoke family")
        # Audit injection must roll back counter/session/digest; a new attempt can then succeed.
        org = orgs[6]
        before = f.snapshot(org)
        with audit_failure(observer, "admin_login_succeeded"):
            login(6, 503)
        require(f.snapshot(org) == before, "Audit failure partially committed login")
        with patch.object(AdminTokens, "issue", side_effect=RuntimeError("Injected signer outage")):
            login(6, 503)
        revoked = observer.execute("SELECT revoked_at FROM faceaccess.auth_session WHERE organization_id=%s", (org,)).fetchone()
        require(revoked is not None and revoked["revoked_at"] is not None, "Signing failure left accessible session")
        # Restart database while workers remain alive and deny access during provider failure.
        def during_outage():
            request("probe", {"organization": orgs[8]}, token=token, status=503)
        observer.close()
        change_db(port, admin, pg_bin, target["data"], during_outage)
        observer = stack.enter_context(connect(port, admin, "accept44_restarted", autocommit=True))
        f.observer = observer
        now[0] += 300
        request("probe", {"organization": orgs[8]}, token=token, status=403)
        provider.terminate()
        provider.join(5)
        before = f.snapshot(orgs[1])
        login(1, 503)
        require(f.snapshot(orgs[1]) == before, "Custody failure partially committed login")
        # Let the genuine 30s database proof expire while other acceptance checks run.
        while time.time() <= float(expired[2]):
            time.sleep(.1)
        before = f.snapshot(orgs[9])
        require(f.finish(orgs[9], expired, int(time.time())//30) is None and f.snapshot(orgs[9]) == before,
                "Expired durable proof committed login")
        # Age session timestamps in the disposable fixture while preserving schema constraints.
        org = orgs[9]
        current = f.proof(org)
        require(f.claim(org, current) is not None, "Live-expiry fixture could not claim")
        cookie_digest = secrets.token_bytes(32)
        session = f.finish(org, current, int(time.time())//30, cookie_digest)
        require(session is not None, "Live-expiry fixture could not create session")
        original = observer.execute("SELECT created_at,expires_at,last_seen_at,idle_expires_at,mfa_verified_at "
                                    "FROM faceaccess.auth_session WHERE organization_id=%s", (org,)).fetchone()
        for dates in (
            "created_at=clock_timestamp()-interval '20 minutes',last_seen_at=clock_timestamp()-interval '2 minutes',idle_expires_at=clock_timestamp()-interval '1 minute',mfa_verified_at=clock_timestamp()-interval '5 minutes'",
            "created_at=clock_timestamp()-interval '9 hours',last_seen_at=clock_timestamp()-interval '2 hours',idle_expires_at=clock_timestamp()-interval '1 hour',expires_at=clock_timestamp()-interval '1 hour',mfa_verified_at=clock_timestamp()-interval '5 minutes'",
            "created_at=clock_timestamp()-interval '20 minutes',mfa_verified_at=clock_timestamp()-interval '16 minutes'",
        ):
            observer.execute("UPDATE faceaccess.auth_session SET " + dates + " WHERE organization_id=%s", (org,))
            require(f.session("probe", org, session["sid"], session["user"]) is None, "Expired live session authorized probe")
            require(f.session("refresh", org, old=cookie_digest, new=secrets.token_bytes(32)) is None, "Expired live session rotated token")
            observer.execute("UPDATE faceaccess.auth_session SET created_at=%s,expires_at=%s,last_seen_at=%s,idle_expires_at=%s,mfa_verified_at=%s WHERE organization_id=%s",
                             (*original.values(), org))
        f.session("logout", org, old=cookie_digest)
        require(f.session("probe", org, session["sid"], session["user"]) is None, "Logout left session authorized")
        print("44.2 passed: durable MFA proof expiry, live session idle/absolute/MFA freshness and logout", flush=True)
        audit = observer.execute("SELECT metadata::text FROM faceaccess.audit_log").fetchall()
        absent(canaries, json.dumps(audit) + (root / "postgres.log").read_text(errors="replace")
               + "".join(path.read_text(errors="replace") for path in logs))
        print("44.2 passed: lifecycle revocation, audit/signing/custody/DB failures, restart and secret redaction; prior activation preserved", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"44.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"44.2 database SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"44.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
