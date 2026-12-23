"""Consolidated Step 53.2 isolated terminal password acceptance."""

import json
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from uuid import UUID, uuid4

import psycopg
from argon2.low_level import Type, verify_secret

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_acceptance import Fixture, audit_failure
from backend.activation_crypto import new_token
from biometric_management_smoke import change, rows
from role_administration_smoke import permission_denied
from subscription_management_api_acceptance import wait_for_clock
from terminal_password_smoke import counts, enroll_terminal, post, run

_SUBJECT_PATH = "/subjects/terminal-password/"
_TERMINAL_PATH = "/device/password/verify"


class Contract:
    def __init__(self, f, fixture, port):
        self.f, self.fixture, self.port = f, fixture, port
        self.secrets = []

    def authenticate(self, account):
        token = self.fixture.control.call("authenticate", account=account, password=self.fixture.identities[account][1])["token"]
        self.secrets.append(token)
        return token

    def evidence(self, token, operation="enroll", *, permitted=True):
        options = dict(token=token, action=operation)
        challenge = self.fixture.control.call("view", **options)["challenge"]
        require(self.fixture.control.call("confirm", **options, challenge=challenge, confirmed=False) is None,
                "Missing affirmation created evidence")
        confirmed = self.fixture.control.call("confirm", **options, challenge=challenge, confirmed=True)
        if not permitted:
            require(confirmed is None, "Protected subject obtained setup evidence")
            return None
        require(confirmed is not None, "Independent subject evidence missing")
        return dict(request_id=str(uuid4()), evidence_id=confirmed["evidence_id"])

    def subject(self, operation, token, body, status):
        return self.fixture.subject_http(_SUBJECT_PATH+operation, body, status, token=token)

    def terminal(self, device, password, username="visitor-next", status=200, **overrides):
        body = dict(request_id=str(uuid4()), username=username, password=password, **overrides)
        return post(self.f, self.fixture.origin, device.context, _TERMINAL_PATH, body, status)

    def terminal_binding(self, device):
        return self.f.org, device.id, bytes.fromhex(device.fingerprint), datetime.fromisoformat(device.until)

    def begin(self, device, username="visitor-next"):
        attempt, request = uuid4(), uuid4()
        with connect(self.port, SERVICE_LOGINS["terminal_verify"], "term532_begin") as conn:
            result = api(conn, "begin_terminal_password", (*self.terminal_binding(device), request, attempt, username))
            require(result["begin_terminal_password"] is not None, "Eligible attempt did not begin")
        return attempt, request

    def finish(self, device, attempt, verified=True, name="term532_finish"):
        with connect(self.port, SERVICE_LOGINS["terminal_verify"], name) as conn:
            return api(conn, "finish_terminal_password", (*self.terminal_binding(device), attempt, verified))["finish_terminal_password"]

    def consume(self, device, attempt, request, **overrides):
        binding = dict(org=self.f.org, device=device.id, fingerprint=device.fingerprint, certificate_expiry=device.until,
                       attempt_id=str(attempt), point=device.point, request_id=str(request))
        return self.fixture.consumer.call("consume", **(binding | overrides))

    def wait_until(self, expiry, follower, application_pattern):
        def deadline():
            require(rows(self.f, "SELECT clock_timestamp()<%s AS open", expiry)[0]["open"],
                    "Deadline passed before observed transaction wait")
            wait_for_clock(self.f.observer, expiry)
        return Fixture(self.port, self.f.observer, None).race(self.f.org, follower, before_release=deadline,
                                                              application_pattern=application_pattern)[0]


def setup_and_scope(c):
    f, fixture = c.f, c.fixture
    uid = fixture.identities["visitor-next"][0]["user_id"]
    protected_token = c.authenticate("protected")
    original = rows(f, "SELECT credential_id,secret_hash,xmin::text AS revision FROM faceaccess.user_credential "
                       "WHERE organization_id=%s AND user_id=%s AND credential_type='PASSWORD'", f.org, f.subject.user_id)
    c.evidence(protected_token, permitted=False)
    token, peer = c.authenticate("visitor-next"), c.authenticate("visitor-standby")
    second_session = c.authenticate("visitor-next")
    password = "Synthetic terminal acceptance " + new_token()
    c.secrets.append(password)
    proof = c.evidence(token)
    body = {**proof, "password": password}
    c.subject("enroll", peer, body, 403)
    c.subject("enroll", second_session, body, 403)
    c.subject("enroll", token, {**body, "organization": f.org}, 422)
    c.subject("enroll", token, {**body, "password": "short"}, 422)
    c.subject("revoke", token, {**proof, "credential_id": 1}, 422)
    c.subject("revoke", token, proof, 403)
    expiry = rows(f, """UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,'{expires_at}',
        to_jsonb(clock_timestamp()+interval '3 seconds')) WHERE action='term53_evidence' AND request_id=%s
        RETURNING (metadata->>'expires_at')::timestamptz AS deadline""", proof["evidence_id"])[0]["deadline"]
    c.wait_until(expiry, lambda: c.subject("enroll", token, body, 403), "runtime_terminal_setup_%")
    require(not rows(f, "SELECT 1 FROM faceaccess.user_credential WHERE organization_id=%s AND user_id=%s", f.org, uid),
            "Expired setup proof installed a credential")

    proof = c.evidence(token)
    c.subject("enroll", token, {**proof, "password": password}, 204)
    c.subject("enroll", token, {**proof, "password": password, "request_id": str(uuid4())}, 403)
    credential = rows(f, """SELECT credential_id,secret_hash FROM faceaccess.user_credential
        WHERE organization_id=%s AND user_id=%s AND credential_type='PASSWORD'""", f.org, uid)[0]
    phc = credential["secret_hash"]
    require(phc.startswith("$argon2id$") and "m=65536,t=3,p=1" in phc
            and verify_secret(phc.encode(), password.encode(), Type.ID), "Stored Argon2id credential profile differs")
    c.secrets.append(phc)
    require(rows(f, "SELECT credential_id,secret_hash,xmin::text AS revision FROM faceaccess.user_credential "
                    "WHERE organization_id=%s AND user_id=%s AND credential_type='PASSWORD'", f.org, f.subject.user_id) == original,
            "Terminal setup changed the protected administrator credential")
    with connect(c.port, SERVICE_LOGINS["terminal_setup"], "term532_cross_tenant") as conn:
        result = api(conn, "apply_terminal_password",
                     (f.foreign.organization_id, uid, uuid4(), UUID(proof["evidence_id"]), "enroll", phc))
        require(result == {"apply_terminal_password": None}, "Foreign tenant accepted subject proof")
        conn.commit()
        require(conn.execute("SELECT nullif(current_setting('app.organization_id',true),'') IS NULL AS clear")
                .fetchone()["clear"], "Tenant context survived commit")

    for role, allowed in (("terminal_evidence", ["record_terminal_password_evidence"]),
                          ("terminal_setup", ["apply_terminal_password"]),
                          ("terminal_verify", ["begin_terminal_password", "finish_terminal_password"]),
                          ("terminal_proof", ["consume_terminal_password"])):
        with connect(c.port, SERVICE_LOGINS[role], "term532_acl") as conn:
            result = conn.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid
                WHERE n.nspname='faceaccess_api' AND has_function_privilege(current_user,p.oid,'EXECUTE') ORDER BY p.proname""").fetchall()
            require([item["proname"] for item in result] == allowed, "Service gained unexpected routine privileges")
        permission_denied(c.port, role, "SELECT * FROM faceaccess.user_credential")
        permission_denied(c.port, role, "SELECT metadata FROM faceaccess.audit_log")
    print("53.2 passed: strict setup routes, session and operation binding, evidence expiry, Argon2id storage and protected admin", flush=True)
    return uid, token, password, credential["credential_id"]


def transport_and_admission(c, password, uid):
    f, a = c.f, c.fixture
    terminal = enroll_terminal(f, a.certs, a.origin, a.point)
    c.secrets.append(terminal.enrollment_secret)
    controller = enroll_terminal(f, a.certs, a.origin, a.point, "GATE_CONTROLLER")
    c.secrets.append(controller.enrollment_secret)
    c.terminal(controller, password, status=403)
    c.terminal(terminal, f.phrase, username="admin", status=403)
    change(f, "roles/assign", user_id=uid, expected_role_id=f.roles["Visitor"], role_id=f.roles["Receptionist/Operator"])
    c.terminal(terminal, password, status=403)
    change(f, "roles/assign", user_id=uid, expected_role_id=f.roles["Receptionist/Operator"], role_id=f.roles["Visitor"])
    c.terminal(terminal, password, status=422, access_point_id=a.point)
    c.terminal(terminal, password, status=422, device_id=terminal.id)
    c.terminal(terminal, password, status=422, tenant=f.org)
    # Both certificates are valid local leaves. Neither is the enrolled leaf for the asserted tenant/device.
    for org in (f.org, f.foreign.organization_id):
        context, _ = a.certs.client(org, terminal.id)
        post(f, a.origin, context, _TERMINAL_PATH,
             dict(request_id=str(uuid4()), username="visitor-next", password=password), 403)

    first = f.limiter.bind("terminal_verify", "accept532_busy_1")
    second = f.limiter.bind("terminal_setup", "accept532_busy_2")
    require(first("reserve", stage="terminal_password", source="127.0.0.1", organization=f.org)
            and second("reserve", stage="terminal_enrollment", source="127.0.0.1", organization=f.org),
            "Could not hold both shared KDF slots")
    try:
        for username in ("visitor-next", "unknown"):
            c.terminal(terminal, password, username, 429)
    finally:
        first("release")
        second("release")
    print("53.2 passed: certificate substitution, device type and routing denial, and shared KDF admission before lookup", flush=True)
    return terminal


def concurrent_failures(c, terminal, uid, cid):
    f = c.f
    attempts = [c.begin(terminal)[0] for _ in range(5)]
    calls = [lambda attempt=attempt: c.finish(terminal, attempt, False, "term532_bad_parallel") for attempt in attempts]
    results = Fixture(c.port, f.observer, None).race(f.org, *calls, application_pattern="term532_bad_parallel")
    require(results == [None]*5, "Failed matches issued a proof")
    record = rows(f, """SELECT failed_attempts,locked_until FROM faceaccess.user_credential
        WHERE organization_id=%s AND credential_id=%s""", f.org, cid)[0]
    require(record["failed_attempts"] == 5 and record["locked_until"] is not None, "Concurrent failures were lost")
    require(c.finish(terminal, attempts[0], False) is None, "Duplicate verifier result changed cooldown")
    require(rows(f, "SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND action='term53_result' "
                    "AND request_id=ANY(%s) AND outcome='DENIED'", f.org, attempts)[0]["n"] == 5,
            "The concurrency window emitted duplicate or missing denial receipts")
    c.terminal(terminal, "Synthetic wrong " + new_token(), status=403)
    f.observer.execute("UPDATE faceaccess.user_credential SET locked_until=clock_timestamp()-interval '1 millisecond' "
                       "WHERE organization_id=%s AND credential_id=%s", (f.org, cid))
    count_before = rows(f, "SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND target_id=%s "
                          "AND action='term53_attempt'", f.org, terminal.id)[0]["n"]
    for _ in range(13):
        c.terminal(terminal, "Synthetic unknown " + new_token(), "unknown", 403)
    count_after = rows(f, "SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND target_id=%s "
                         "AND action='term53_attempt'", f.org, terminal.id)[0]["n"]
    require(count_before<12 and count_after == 12, "The verified-device attempt window did not bound inserts")
    require(rows(f, "SELECT failed_attempts FROM faceaccess.user_credential WHERE organization_id=%s AND user_id=%s",
                 f.org, uid)[0]["failed_attempts"] == 5, "Unknown candidates incremented real credential counters")
    print("53.2 passed: observed concurrent failures, one receipt per result, credential cooldown and device attempt budget", flush=True)


def exact_deadlines_and_races(c, device, uid, credential):
    f = c.f
    attempt, request = c.begin(device)
    attempt_deadline = rows(f, """UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,'{expires_at}',
        to_jsonb(clock_timestamp()+interval '3 seconds')) WHERE action='term53_attempt' AND request_id=%s
        RETURNING (metadata->>'expires_at')::timestamptz AS deadline""", attempt)[0]["deadline"]
    result = c.wait_until(attempt_deadline, lambda: c.finish(device, attempt, name="term532_attempt_cutoff"), "term532_attempt_cutoff")
    require(result is None and not rows(f, """SELECT 1 FROM faceaccess.audit_log
        WHERE action='term53_result' AND request_id=%s AND outcome='SUCCESS'""", attempt), "Expired attempt issued proof")

    attempt, request = c.begin(device)
    proof = c.finish(device, attempt)
    require(proof is not None, "Could not stage an unconsumed proof")
    proof_time = rows(f, """SELECT (metadata->>'expires_at')::timestamptz-occurred_at AS lifetime
        FROM faceaccess.audit_log WHERE action='term53_result' AND request_id=%s""", attempt)[0]["lifetime"]
    require(proof_time.total_seconds() == 30, "Unclipped proof deadline differs from exact isolated lifetime")
    require(c.consume(device, attempt, request, point=device.point+1) is None
            and c.consume(device, attempt, uuid4()) is None, "Substituted proof routing succeeded")
    deadline = rows(f, """UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,'{expires_at}',
        to_jsonb(clock_timestamp()+interval '3 seconds')) WHERE action='term53_result' AND request_id=%s
        RETURNING (metadata->>'expires_at')::timestamptz AS deadline""", attempt)[0]["deadline"]
    require(c.wait_until(deadline, lambda: c.consume(device, attempt, request), "runtime_terminal_proof_%") is None,
            "Expired proof survived a real lock wait")

    credential_expiry = rows(f, """UPDATE faceaccess.user_credential
        SET expires_at=clock_timestamp()+interval '4 seconds' WHERE organization_id=%s AND credential_id=%s
        RETURNING expires_at""", f.org, credential)[0]["expires_at"]
    attempt, request = c.begin(device)
    clipped = c.finish(device, attempt)
    require(clipped is not None and datetime.fromisoformat(clipped["expires_at"]) == credential_expiry,
            "Proof lifetime was not clipped to credential expiry")
    require(c.wait_until(credential_expiry, lambda: c.consume(device, attempt, request), "runtime_terminal_proof_%") is None,
            "Proof survived credential expiry")
    f.observer.execute("UPDATE faceaccess.user_credential SET expires_at=NULL WHERE organization_id=%s AND credential_id=%s",
                       (f.org, credential))

    attempt, request = c.begin(device)
    require(c.finish(device, attempt) is not None, "Lifecycle proof did not stage")
    profile = f.call("users/get", user_id=uid)
    suspended = change(f, "users/suspend", user_id=uid, expected_updated_at=profile["updated_at"])
    change(f, "users/reactivate", user_id=uid, expected_updated_at=suspended["updated_at"])
    require(c.consume(device, attempt, request) is None, "Reactivation resurrected old proof")

    attempt, request = c.begin(device)
    require(c.finish(device, attempt) is not None, "Proof did not stage for consumption race")
    def take():
        with connect(c.port, SERVICE_LOGINS["terminal_proof"], "term532_consumption") as conn:
            return api(conn, "consume_terminal_password", (*c.terminal_binding(device), attempt, device.point, request)
                       )["consume_terminal_password"]
    results = Fixture(c.port, f.observer, None).race(f.org, take, take, application_pattern="term532_consumption")
    require(sum(result is not None for result in results) == 1, "Concurrent proof consumption did not have one winner")
    print("53.2 passed: attempt and proof cutoffs during observed waits, binding substitution, lifecycle invalidation and one winning consumer", flush=True)


def failure_and_compatibility(c, device, password, admin, pg_bin):
    f = c.f
    body = dict(request_id=str(uuid4()), username="visitor-next", password=password)
    with audit_failure(f.observer, "term53_result"):
        post(f, c.fixture.origin, device.context, _TERMINAL_PATH, body, 503)
    require(not rows(f, """SELECT 1 FROM faceaccess.audit_log a JOIN faceaccess.audit_log r USING(organization_id,request_id)
        WHERE a.organization_id=%s AND a.action='term53_attempt' AND a.metadata->>'terminal_request'=%s
            AND r.action='term53_result' AND r.outcome='SUCCESS'""", f.org, body["request_id"]), "Audit failure left valid proof")
    post(f, c.fixture.origin, device.context, _TERMINAL_PATH, body, 403)
    c.terminal(device, password)
    change_db(c.port, admin, pg_bin, f.directory, lambda: c.terminal(device, password, status=503))
    f.observer = f.stack.enter_context(connect(c.port, admin, "term532_reconnected", autocommit=True))
    c.terminal(device, password)
    standby = c.authenticate("visitor-standby")
    evidence = c.evidence(standby)
    c.fixture.provider.terminate()
    c.fixture.provider.join(5)
    require(not c.fixture.provider.is_alive(), "Subject provider did not stop")
    c.subject("enroll", standby, {**evidence, "password": password}, 503)

    c.fixture.verify_channel.close()
    c.terminal(device, password, status=503)
    f.call("probe", 204)
    user = c.fixture.identities["visitor-standby"][0]["user_id"]
    for route, fields in (("roles/list", {}), ("users/list", {}), ("facilities/access-points/list", {}),
                          ("access-plans/list", {}), ("access-permissions/list", {}), ("devices/list", {}),
                          ("biometrics/consents/list", {"user_id": user})):
        f.call(route, **fields)
    require(counts(f) == c.fixture.before, "Terminal verification supplied entry or session authority")
    audit = json.dumps(rows(f, "SELECT action,metadata FROM faceaccess.audit_log WHERE organization_id=%s", f.org))
    absent((*c.secrets, f.phrase, f.phc, f.token, *(value[1] for value in c.fixture.identities.values())),
           audit + (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("53.2 passed: audit rollback and safe retry, database recovery, isolated provider/worker failures, redaction and Steps 44–52 compatibility", flush=True)


def acceptance(f, fixture, port, admin, pg_bin):
    c = Contract(f, fixture, port)
    uid, _, password, credential = setup_and_scope(c)
    terminal = transport_and_admission(c, password, uid)
    concurrent_failures(c, terminal, uid, credential)
    fresh = enroll_terminal(f, fixture.certs, fixture.origin, fixture.point)
    c.secrets.append(fresh.enrollment_secret)
    exact_deadlines_and_races(c, fresh, uid, credential)
    failure_and_compatibility(c, fresh, password, admin, pg_bin)


if __name__ == "__main__":
    try:
        port, admin, pg_bin = int(sys.argv[1]), sys.argv[2], sys.argv[3]
        run(port, admin, acceptance=lambda f, fixture: acceptance(f, fixture, port, admin, pg_bin))
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"53.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"53.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"53.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
