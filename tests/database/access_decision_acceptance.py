"""Consolidated Step 54.2 acceptance using isolated PostgreSQL and mutual TLS."""

import json
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

import jwt
import psycopg

from access_decision_smoke import _PATH, assert_decision, run
from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_acceptance import Fixture
from administrator_login_smoke import start_worker
from backend.activation_runtime import PrivateClient
from biometric_management_smoke import change, rows
from permission_management_api_smoke import _UNBOUNDED, schedule_checks
from role_administration_smoke import permission_denied
from subscription_management_api_acceptance import wait_for_clock
from terminal_password_smoke import counts, enroll_terminal, post, start_terminal


class Acceptance:
    def __init__(self, f, fixture, port):
        self.f, self.fixture, self.port = f, fixture, port
        self.user = fixture.user["user_id"]
        self.secrets = [*fixture.canaries, f.phc, f.phrase, f.token, f.refresh]

    def terminal(self, point=None):
        terminal = enroll_terminal(self.f, self.fixture.certs, self.fixture.origin, point or self.fixture.point)
        self.secrets.append(terminal.enrollment_secret)
        return terminal

    def proof(self, terminal):
        request = str(uuid4())
        result = post(self.f, self.fixture.origin, terminal.context, "/device/password/verify",
                      dict(request_id=request, username="access-visitor", password=self.fixture.password), 200)
        return dict(request_id=request, attempt_id=result["attempt_id"])

    def authorize(self, terminal, proof, status=200, *, context=None):
        return post(self.f, self.fixture.origin, context or terminal.context, _PATH, proof, status)

    def decide(self, terminal, expected, proof=None):
        value = proof or self.proof(terminal)
        result = self.authorize(terminal, value)
        assert_decision(self.f, result, value, self.user, terminal.id, terminal.point, expected)
        return result

    def call_db(self, conn, terminal, proof, *, org=None):
        args = (org or self.f.org, terminal.id, bytes.fromhex(terminal.fingerprint),
                datetime.fromisoformat(terminal.until), UUID(proof["attempt_id"]), UUID(proof["request_id"]))
        return api(conn, "authorize_terminal_access", args)["authorize_terminal_access"]

    def receipts(self, proof):
        return rows(self.f, """SELECT action FROM faceaccess.audit_log WHERE organization_id=%s AND (
            (action='term53_consumed' AND request_id=%s)
            OR (action='step54_access_decision' AND metadata->>'proof_attempt'=%s))
            ORDER BY action""", self.f.org, proof["attempt_id"], proof["attempt_id"])

    def cross_deadline(self, deadline, call):
        def wait():
            require(rows(self.f, "SELECT clock_timestamp()<%s AS pending", deadline)[0]["pending"],
                    "Deadline elapsed before the observed advisory lock wait")
            wait_for_clock(self.f.observer, deadline)
        return Fixture(self.port, self.f.observer, None).race(
            self.f.org, call, before_release=wait, application_pattern="runtime_access_decision_%")[0]

    def grant(self, **fields):
        return change(self.f, "access-permissions/create", 201, zone_id=self.fixture.zone,
                      **(_UNBOUNDED | fields))

    def revoke(self, grant):
        change(self.f, "access-permissions/revoke", permission_id=grant["permission_id"],
               expected_updated_at=grant["updated_at"])

    def check_boundaries(self, admin, cases):
        with connect(self.port, admin, "access542_schedule_projection") as conn:
            conn.execute("SELECT faceaccess.set_tenant_context(%s)", (self.f.org,))
            conn.execute("SET LOCAL ROLE faceaccess_access_decision_owner")
            for at, expected in cases:
                instant = datetime.fromisoformat(at) if isinstance(at, str) else at
                result = conn.execute("SELECT faceaccess_auth_internal.permission_applies(%s,%s,%s,%s) AS applies",
                                      (self.f.org, self.user, self.fixture.zone, instant)).fetchone()
                require(result["applies"] is expected,
                        f"Decision evaluator at {instant.isoformat()} returned {result['applies']}, expected {expected}")


def transport_and_scope(c):
    f = c.f
    terminal = c.terminal()
    sibling = change(f, "facilities/access-points/create", 201, zone_id=c.fixture.zone,
                     name="Second entry", type="GATE")["access_point_id"]
    peer = c.terminal(sibling)
    proof = c.proof(terminal)
    current = counts(f)
    for body in ({}, [], {**proof, "attempt_id": True}, {**proof, "attempt_id": None},
                 {**proof, "request_id": "bad"}, {**proof, "request_id": str(UUID(int=0))},
                 {**proof, "organization_id": f.org}, {**proof, "method": "FACE"}):
        c.authorize(terminal, body, 422)
    for content, body, status in (("text/plain", b"{}", 403), ("application/json", b"{", 422),
                                  ("application/json", b" " * 1025, 413)):
        request = Request(c.fixture.origin + _PATH, body, {"Content-Type": content})
        try:
            with urlopen(request, context=terminal.context, timeout=8):
                raise AssertionError("Invalid terminal request was accepted")
        except HTTPError as response:
            with response:
                require(response.code == status and response.headers["Cache-Control"] == "no-store"
                        and json.load(response) == {"status": "denied"}, "Invalid HTTPS request leaked details")
    c.authorize(peer, proof, 403)
    for org in (f.org, f.foreign.organization_id):
        substitute, _ = c.fixture.certs.client(org, terminal.id)
        c.authorize(terminal, proof, 403, context=substitute)
    c.authorize(terminal, {**proof, "attempt_id": str(uuid4())}, 403)

    role = SERVICE_LOGINS["access_decision"]
    with connect(c.port, role, "access542_scope") as conn:
        acl = conn.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid
            WHERE n.nspname='faceaccess_api' AND has_function_privilege(current_user,p.oid,'EXECUTE')
            ORDER BY p.proname""").fetchall()
        require(acl == [{"proname": "authorize_terminal_access"}], "Decision login gained unrelated access")
        require(c.call_db(conn, terminal, proof, org=f.foreign.organization_id) is None,
                "Foreign database scope accepted the proof")
        conn.commit()
        require(conn.execute("SELECT nullif(current_setting('app.organization_id',true),'') IS NULL AS clear")
                .fetchone()["clear"], "Decision scope leaked across transactions")
    for role, query in (
        ("access_decision", "SET ROLE faceaccess_access_decision_owner"),
        ("access_decision", "SELECT faceaccess.set_tenant_context(1)"),
        ("access_decision", "SELECT embedding_encrypted FROM faceaccess.face_data"),
        ("access_decision", "SELECT * FROM faceaccess.auth_session"),
        ("access_decision", "SELECT * FROM faceaccess.audit_log"),
        ("terminal_verify", "SELECT faceaccess_api.authorize_terminal_access(1,1,NULL,now(),NULL,NULL)"),
        ("device_identity", "SELECT faceaccess_api.authorize_terminal_access(1,1,NULL,now(),NULL,NULL)"),
        ("permission_admin", "SELECT faceaccess_api.authorize_terminal_access(1,1,NULL,now(),NULL,NULL)"),
    ):
        permission_denied(c.port, role, query)
    require(counts(f) == current and not c.receipts(proof), "Rejected input spent a proof or recorded a decision")
    c.decide(terminal, "DENIED", proof)
    print("54.2 passed: strict HTTPS, mTLS and proof substitution denial, tenant context and exact service ACL", flush=True)


def eligibility(c, admin):
    f = c.f
    terminal = c.terminal()
    schedule_checks(c.port, admin, f.org)
    plan = change(f, "access-plans/create", 201, name="Boundary plan", description=None,
                  duration_days=None, price=None, currency_code=None)["plan_id"]
    plan_grant = c.grant(plan_id=plan)
    term = change(f, "subscriptions/create", 201, plan_id=plan, user_id=c.user)
    grant = c.grant(user_id=c.user)
    c.decide(terminal, "GRANTED")
    c.revoke(grant)
    c.decide(terminal, "GRANTED")

    expiry_proof = c.proof(terminal)
    term_end = rows(f, """UPDATE faceaccess.user_access_plan SET end_at=clock_timestamp()+interval '3 seconds'
        WHERE organization_id=%s AND user_access_plan_id=%s RETURNING end_at""",
                    f.org, term["user_access_plan_id"])[0]["end_at"]
    result = c.cross_deadline(term_end, lambda: c.authorize(terminal, expiry_proof))
    assert_decision(f, result, expiry_proof, c.user, terminal.id, terminal.point, "DENIED")
    period = rows(f, """SELECT occurred_at FROM faceaccess.access_log WHERE organization_id=%s AND request_id=%s""",
                  f.org, result["decision_id"])[0]["occurred_at"]
    require(period >= term_end, "Decision used a pre-lock subscription clock")
    term_start = datetime.fromisoformat(term["start_at"])
    tick = timedelta(microseconds=1)
    c.check_boundaries(admin, ((term_start - tick, False), (term_start, True),
                               (term_end - tick, True), (term_end, False)))
    c.revoke(plan_grant)

    # Seed withdrawn consent without starting a second subject provider. Password entry must still work.
    f.observer.execute("""INSERT INTO faceaccess.biometric_consent
        (organization_id,user_id,policy_version,policy_document_hash,purpose,collection_method,granted_at,withdrawn_at)
        VALUES(%s,%s,'synthetic',decode(repeat('00',32),'hex'),'FACE_ENTRY','fixture',
        clock_timestamp()-interval '1 day',clock_timestamp())""", (f.org, c.user))
    daily = c.grant(user_id=c.user, start_time="01:15", end_time="01:45",
                    start_at="2026-01-01T00:00:00Z", end_at="2027-01-01T00:00:00Z")
    c.check_boundaries(admin, (("2026-11-01T05:14:59.999999Z", False), ("2026-11-01T05:15:00Z", True),
                               ("2026-11-01T06:30:00Z", True), ("2026-11-01T06:45:00Z", False)))
    c.revoke(daily)
    overnight = c.grant(user_id=c.user, start_time="22:00", end_time="06:00",
                        start_at="2026-01-02T03:00:00Z", end_at="2026-01-03T04:00:00Z")
    c.check_boundaries(admin, (("2026-01-02T02:59:59.999999Z", False), ("2026-01-02T03:00:00Z", True),
                               ("2026-01-02T10:59:59.999999Z", True), ("2026-01-02T11:00:00Z", False),
                               ("2026-01-03T03:59:59.999999Z", True), ("2026-01-03T04:00:00Z", False)))
    c.revoke(overnight)
    direct = c.grant(user_id=c.user)
    c.decide(terminal, "GRANTED")

    proof = c.proof(terminal)
    expires = rows(f, """UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,'{expires_at}',
        to_jsonb(clock_timestamp()+interval '3 seconds')) WHERE organization_id=%s
        AND action='term53_result' AND request_id=%s
        RETURNING (metadata->>'expires_at')::timestamptz AS expiry""", f.org, proof["attempt_id"])[0]["expiry"]
    count = counts(f)
    c.cross_deadline(expires, lambda: c.authorize(terminal, proof, 403))
    require(counts(f) == count and not c.receipts(proof), "Expired proof left a decision or a consumption receipt")
    c.revoke(direct)
    print("54.2 passed: additive grants, subscription and proof expiry under lock, schedule and DST bounds, withdrawn consent independence",
          flush=True)


def concurrency(c):
    f = c.f
    terminal = c.terminal()
    c.grant(user_id=c.user)
    proof = c.proof(terminal)
    before = counts(f)

    def contender(index):
        with connect(c.port, SERVICE_LOGINS["access_decision"], f"access542_race_{index}") as conn:
            return c.call_db(conn, terminal, proof)

    results = Fixture(c.port, f.observer, None).race(f.org, lambda: contender(1), lambda: contender(2),
                                                     application_pattern="access542_race_%")
    winners = [result for result in results if result is not None]
    require(len(winners) == 1 and counts(f)["access_decisions"] == before["access_decisions"] + 1,
            "Concurrent proof use did not commit exactly one decision")
    assert_decision(f, winners[0], proof, c.user, terminal.id, terminal.point, "GRANTED")
    c.authorize(terminal, proof, 403)

    stale = c.proof(terminal)
    claims = jwt.decode(f.token, options={"verify_signature": False})
    user = f.call("users/get", user_id=c.user)
    args = (f.org, int(claims["sid"]), f.subject.user_id, claims["exp"], uuid4(), "SUSPEND", c.user,
            datetime.fromisoformat(user["updated_at"]), True)
    with connect(c.port, SERVICE_LOGINS["user_admin"], "access542_suspend") as leader, ThreadPoolExecutor() as pool:
        state = api(leader, "admin_user_lifecycle", args)["admin_user_lifecycle"]
        require(state is not None and not state["is_active"], "Suspension did not stage")
        follower = pool.submit(c.authorize, terminal, stale, 403)
        try:
            end = time.monotonic()+3
            while not rows(f, """SELECT EXISTS(SELECT FROM pg_stat_activity
                WHERE application_name LIKE %s AND wait_event='advisory'
                  AND %s=ANY(pg_blocking_pids(pid))) AS waiting""", "runtime_access_decision_%",
                           leader.info.backend_pid)[0]["waiting"]:
                require(time.monotonic() < end, "Authorization did not wait behind committed lifecycle change")
                time.sleep(.02)
            leader.commit()
        finally:
            leader.rollback()
        follower.result(timeout=8)
    require(not c.receipts(stale), "Concurrent suspension still allowed proof consumption")
    user = f.call("users/get", user_id=c.user)
    change(f, "users/reactivate", user_id=c.user, expected_updated_at=user["updated_at"])
    c.authorize(terminal, stale, 403)
    c.decide(terminal, "DENIED")
    c.grant(user_id=c.user)
    c.decide(terminal, "GRANTED")
    print("54.2 passed: two authenticated proof contenders, one decision, committed suspension rejection and fresh reactivation", flush=True)


def recovery(c, admin, postgres_bin):
    f = c.f
    terminal = c.terminal()
    proof = c.proof(terminal)
    before = counts(f)
    f.observer.close()
    change_db(c.port, admin, postgres_bin, f.directory, lambda: c.authorize(terminal, proof, 503))
    f.observer = f.stack.enter_context(connect(c.port, admin, "access542_recovered", autocommit=True))
    require(counts(f) == before and not c.receipts(proof), "Database outage changed committed state")
    c.decide(terminal, "GRANTED", proof)
    c.authorize(terminal, proof, 403)
    c.decide(terminal, "GRANTED")
    identities = rows(f, """SELECT DISTINCT usename,application_name FROM pg_stat_activity
        WHERE application_name LIKE %s OR application_name LIKE %s""",
                      "runtime_access_decision_%", "runtime_terminal_verify_%")
    require({row["usename"] for row in identities} >= {SERVICE_LOGINS["access_decision"], SERVICE_LOGINS["terminal_verify"]},
            "Decision and verification workers did not use distinct authenticated database connections")

    unspent = c.proof(terminal)
    c.fixture.channel.close()
    c.authorize(terminal, unspent, 503)
    require(not c.receipts(unspent), "Worker channel loss spent the proof")
    post(f, c.fixture.origin, terminal.context, "/device/identity", {}, 200)
    channel, _ = start_worker(f.stack, c.port, "access_decision", f.limiter)
    _, c.fixture.origin, _, _, _ = start_terminal(f, c.port, access_decision=PrivateClient(channel), certs=c.fixture.certs)
    c.decide(terminal, "GRANTED", unspent)
    c.authorize(terminal, unspent, 403)
    f.call("probe", 204)
    for path, fields in (("roles/list", {}), ("users/list", {}), ("facilities/locations/list", {}),
                         ("access-plans/list", {}), ("access-permissions/list", {}), ("devices/list", {}),
                         ("biometrics/consents/list", {"user_id": c.user})):
        f.call(path, **fields)
    absent(c.secrets, json.dumps(rows(f, "SELECT action,metadata FROM faceaccess.audit_log WHERE organization_id=%s", f.org)) +
           (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("54.2 passed: isolated database and worker restart, safe retry, distinct database logins, redaction and Steps 44–53 compatibility",
          flush=True)


def accept(f, fixture, port, admin, postgres_bin):
    baseline = counts(f)
    c = Acceptance(f, fixture, port)
    transport_and_scope(c)
    eligibility(c, admin)
    concurrency(c)
    recovery(c, admin, postgres_bin)
    current = counts(f)
    require(current["sessions"] == baseline["sessions"] and current["commands"] == baseline["commands"],
            "Acceptance created a dashboard session or gate command")


if __name__ == "__main__":
    port, admin, postgres_bin = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    try:
        run(port, admin, acceptance=lambda f, fixture: accept(f, fixture, port, admin, postgres_bin))
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"54.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"54.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"54.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
