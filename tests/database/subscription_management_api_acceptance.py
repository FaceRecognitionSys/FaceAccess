"""Consolidated Step 49.2 acceptance through isolated HTTPS and PostgreSQL."""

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

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_acceptance import Fixture
from backend.administrator_auth import AdminTokens
from role_administration_acceptance import expect_error
from role_administration_smoke import fixture_family, fixture_user, permission_denied
from subscription_management_api_smoke import run as exercise_contract
from user_management_smoke import revision


def change(f, path, status=200, **fields):
    return f.call(path, status, request_id=str(uuid4()), **fields)


def plan_fields(name, **overrides):
    return dict({"name": name, "description": None, "duration_days": None, "price": None, "currency_code": None}, **overrides)


def validation_and_privileges(f, port, binding, uid):
    for route, fields in (
        ("access-plans/list", {"after": -1}), ("access-plans/list", {"after": 2**63}),
        ("access-plans/list", {"prefix": "\n"}), ("access-plans/list", {"active": "false"}),
        ("access-plans/get", {"plan_id": True}), ("subscriptions/get", {"user_access_plan_id": "1"}),
        ("subscriptions/list", {"derived_state": "ACTIVE"}), ("subscriptions/list", {"user_id": 0}),
        ("subscriptions/create", {"user_id": uid, "plan_id": 1, "start_at": "2026-01-01T00:00:00", "request_id": str(uuid4())}),
        ("subscriptions/renew", {"user_access_plan_id": 1, "expected_updated_at": "infinity", "request_id": str(uuid4())}),
        ("access-plans/create", dict(plan_fields("Zero correlation"), request_id=str(UUID(int=0)))),
    ):
        f.call(route, 422, **fields)
    for fields in ({"price": "1e2", "currency_code": "USD"}, {"price": "100000000.00", "currency_code": "USD"},
                   {"price": "-0.01", "currency_code": "USD"}, {"price": "1.00", "currency_code": "US1"},
                   {"duration_days": 2**31}, {"duration_days": 0}, {"price": "1.00", "currency_code": "USD\n"}):
        change(f, "access-plans/create", 422, **plan_fields("Invalid", **fields))
    headers = {"Origin": f.origin, "Content-Type": "application/json", "X-FaceAccess-Activation": "1", "Authorization": "Bearer " + f.token}
    for status, body, supplied in ((403, json.dumps({"organization": f.org}).encode(), dict(headers, Origin="https://other.example.invalid")),
                                  (422, b'{"bad":', headers), (413, b" " * 8193, headers)):
        try:
            with urlopen(Request(f.origin + "/admin/access-plans/list", body, supplied), context=f.context, timeout=10):
                raise AssertionError("Invalid HTTPS request succeeded")
        except HTTPError as response:
            require(response.code == status and response.headers["Cache-Control"] == "no-store"
                    and json.load(response) == {"status": "denied"}, "Unexpected redacted HTTPS rejection")

    maximum = change(f, "access-plans/create", 201, **plan_fields("Maximum exact value", price="99999999.99", currency_code="EUR"))
    minimum = change(f, "access-plans/create", 201, **plan_fields("Zero exact value", price="0", currency_code="USD"))
    require(maximum["price"] == "99999999.99" and minimum["price"] == "0.00", "Decimal values were rounded or lost")
    foreign_role = f.observer.execute("SELECT role_id FROM faceaccess.role WHERE organization_id=%s AND name='Visitor'",
                                      (f.foreign.organization_id,)).fetchone()["role_id"]
    foreign_user = fixture_user(f.observer, f.foreign.organization_id, foreign_role)
    change(f, "subscriptions/create", 403, user_id=foreign_user, plan_id=maximum["plan_id"])
    f.observer.execute("""INSERT INTO faceaccess.access_plan(organization_id,name,description,updated_at)
        SELECT %s,'Page_%%'||g,repeat('字',255),clock_timestamp() FROM generate_series(1,51) g""", (f.org,))
    f.observer.execute("""INSERT INTO faceaccess.user_access_plan(organization_id,user_id,plan_id,start_at,end_at,updated_at)
        SELECT %s,%s,%s,statement_timestamp()-make_interval(days=>g+1),
            statement_timestamp()-make_interval(days=>g+1)+interval '1 hour',statement_timestamp()
        FROM generate_series(1,51) g""", (f.org, uid, minimum["plan_id"]))
    for route, key, filters in (("access-plans/list", "plan_id", {"prefix": "PAGE_%"}),
                                 ("subscriptions/list", "user_access_plan_id", {"plan_id": minimum["plan_id"], "derived_state": "EXPIRED"})):
        first = f.call(route, **filters)
        last = f.call(route, after=first["next_after"], **filters)
        ids = [item[key] for item in first["items"] + last["items"]]
        require(len(first["items"]) == 50 and len(last["items"]) == 1 and last["next_after"] is None
                and ids == sorted(set(ids)) and first["next_after"] == ids[49], "Bounded page or literal ordering differs")

    routines = f.observer.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='faceaccess_api' AND has_function_privilege('faceaccess_subscription_admin',p.oid,'EXECUTE')""").fetchall()
    require(sorted(row["proname"] for row in routines) == ["admin_access_plan_change", "admin_entitlement_read", "admin_subscription_change"],
            "Unexpected subscription routine grants")
    for role, query in (
        ("subscription_admin", "SELECT * FROM faceaccess.user_access_plan"),
        ("subscription_admin", "DELETE FROM faceaccess.access_plan"),
        ("subscription_admin", "SELECT faceaccess_api.admin_user_get(1,1,1,1,1)"),
        ("user_admin", "SELECT faceaccess_api.admin_entitlement_read(1,1,1,1,'access_plan',NULL,0,NULL,NULL,NULL,NULL,NULL)"),
    ):
        permission_denied(port, role, query)
    with connect(port, SERVICE_LOGINS["subscription_admin"], "accept492_context") as conn:
        tail = ("access_plan", None, 0, None, None, None, None, None)
        require(api(conn, "admin_entitlement_read", (*binding, *tail))["admin_entitlement_read"] is not None, "Authorized read failed")
        conn.commit()
        require(conn.execute("SELECT nullif(current_setting('app.organization_id',true),'') AS scope").fetchone()["scope"] is None,
                "Worker leaked tenant context")
        require(api(conn, "admin_entitlement_read", (f.foreign.organization_id, *binding[1:], *tail))["admin_entitlement_read"] is None,
                "Foreign tenant accepted the original session")
    with connect(port, f.observer.info.user, "accept492_user_lock_policy") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (f.org,))
        # Probe RLS independently of the generated identity and normal column grants.
        conn.execute("GRANT UPDATE (is_active) ON faceaccess.app_user TO faceaccess_subscription_admin_owner")
        conn.execute("SET LOCAL ROLE faceaccess_subscription_admin_owner")
        require(conn.execute("SELECT user_id FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s",
                             (f.org, uid)).fetchone() is not None, "User lock policy fixture is not visible")
        expect_error(lambda: conn.execute("UPDATE faceaccess.app_user SET is_active=is_active WHERE organization_id=%s AND user_id=%s",
                                         (f.org, uid)), "42501")
        conn.rollback()
    print("49.2 passed: all 11 endpoints, strict validation, exact prices, bounded pages and restricted tenant scope", flush=True)


def wait_for_clock(observer, target):
    remaining = observer.execute("SELECT extract(epoch FROM (%s::timestamptz-clock_timestamp())) AS remaining", (target,)).fetchone()["remaining"]
    if remaining > 0:
        time.sleep(float(remaining) + .03)


def validity_boundaries(f, port, uid):
    plan = change(f, "access-plans/create", 201, **plan_fields("Validity fixture"))
    start = f.observer.execute("SELECT clock_timestamp()+interval '4 seconds' AS starts").fetchone()["starts"]
    end = start + timedelta(seconds=4)
    term = change(f, "subscriptions/create", 201, user_id=uid, plan_id=plan["plan_id"], start_at=start.isoformat(), end_at=end.isoformat())
    tid = term["user_access_plan_id"]
    require(term["derived_state"] == "SCHEDULED", "New future term is not scheduled")
    with connect(port, f.observer.info.user, "accept492_clock_projection") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (f.org,))
        conn.execute("SET LOCAL ROLE faceaccess_subscription_admin_owner")
        for moment, expected in ((start-timedelta(microseconds=1), "SCHEDULED"), (start, "CURRENT"),
                                 (end-timedelta(microseconds=1), "CURRENT"), (end, "EXPIRED")):
            state = conn.execute("""SELECT derived_state FROM faceaccess_auth_internal.entitlement_rows(%s,'user_access_plan',%s)
                WHERE id=%s""", (f.org, moment, tid)).fetchone()["derived_state"]
            require(state == expected, "Exact half-open validity boundary failed")
        conn.rollback()
    wait_for_clock(f.observer, start)
    require(f.call("subscriptions/get", user_access_plan_id=tid)["derived_state"] == "CURRENT", "HTTPS did not evaluate start time")
    wait_for_clock(f.observer, end)
    expired = f.call("subscriptions/get", user_access_plan_id=tid)
    require(expired["derived_state"] == "EXPIRED" and expired["status"] == "ACTIVE"
            and expired["updated_at"] == term["updated_at"], "Read-time expiry rewrote the stored term")
    change(f, "subscriptions/suspend", 403, user_access_plan_id=tid, expected_updated_at=expired["updated_at"])
    new_end = (end + timedelta(hours=1)).isoformat()
    renewed = change(f, "subscriptions/renew", 201, user_access_plan_id=tid, expected_updated_at=expired["updated_at"], end_at=new_end)
    require(datetime.fromisoformat(renewed["start_at"]) >= end and f.call("subscriptions/get", user_access_plan_id=tid) == expired,
            "Expired-term renewal did not retain the predecessor")
    print("49.2 passed: exact start/end and adjacent microseconds, live expiry and expired-term renewal", flush=True)


def concurrent_changes(f, port, binding, uid):
    def commit_before_http(arguments, follower):
        with connect(port, SERVICE_LOGINS["subscription_admin"], "accept492_leader") as leader, ThreadPoolExecutor(max_workers=1) as pool:
            row = api(leader, "admin_subscription_change", (*binding, *arguments))["admin_subscription_change"]
            require(row is not None, "Independent subscription transaction did not stage")
            pending = pool.submit(follower)
            try:
                deadline = time.monotonic() + 3
                while not f.observer.execute("""SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name='runtime_subscription_admin_441'
                    AND wait_event='advisory' AND %s=ANY(pg_blocking_pids(pid))) AS waiting""",
                    (leader.info.backend_pid,)).fetchone()["waiting"]:
                    require(time.monotonic() < deadline, "HTTPS request did not wait for the independent writer")
                    time.sleep(.02)
                leader.commit()
            finally:
                leader.rollback()
            pending.result(timeout=8)
            return row

    plan = change(f, "access-plans/create", 201, **plan_fields("Concurrent term"))
    pid = plan["plan_id"]
    first = commit_before_http(("create", uuid4(), None, None, uid, pid, None, None, False),
                               lambda: change(f, "subscriptions/create", 403, user_id=uid, plan_id=pid))
    tid = first["user_access_plan_id"]
    end = datetime.fromisoformat(first["start_at"]) + timedelta(days=1)
    second = commit_before_http(("renew", uuid4(), tid, revision(first), None, None, None, end, True),
        lambda: change(f, "subscriptions/renew", 403, user_access_plan_id=tid, expected_updated_at=first["updated_at"],
                       end_at=end.isoformat(), close_open_term=True))
    history = f.call("subscriptions/list", plan_id=pid, user_id=uid)["items"]
    require([row["user_access_plan_id"] for row in history] == [tid, second["user_access_plan_id"]]
            and datetime.fromisoformat(history[0]["end_at"]) == datetime.fromisoformat(second["start_at"])
            and datetime.fromisoformat(history[1]["start_at"]) == datetime.fromisoformat(second["start_at"])
            and datetime.fromisoformat(history[1]["end_at"]) == datetime.fromisoformat(second["end_at"]),
            "Concurrent requests duplicated assignments or successor terms")
    sid = second["user_access_plan_id"]
    suspended = change(f, "subscriptions/suspend", user_access_plan_id=sid, expected_updated_at=second["updated_at"])
    change(f, "access-plans/retire", 403, plan_id=pid, expected_updated_at=plan["updated_at"])
    change(f, "subscriptions/revoke", user_access_plan_id=sid, expected_updated_at=suspended["updated_at"])
    with connect(port, SERVICE_LOGINS["subscription_admin"], "accept492_rollback") as conn:
        staged = api(conn, "admin_access_plan_change", (*binding, "retire", uuid4(), pid, revision(plan), None, None, None, None, None))["admin_access_plan_change"]
        require(staged is not None and not staged["is_active"], "Explicit rollback fixture did not reach retirement")
        conn.rollback()
    require(f.call("access-plans/get", plan_id=pid) == plan, "Explicit rollback left a partial retirement")
    retired = change(f, "access-plans/retire", plan_id=pid, expected_updated_at=plan["updated_at"])
    require(not retired["is_active"] and len(f.call("subscriptions/list", plan_id=pid)["items"]) == 2,
            "Retirement lost term history")
    print("49.2 passed: observed concurrent assignment and renewal, suspended dependency, explicit rollback and history", flush=True)


def authorization_boundaries(f, port, binding):
    org, sid, _, _ = binding
    race = Fixture(port, f.observer, None).race
    original = f.observer.execute("""SELECT created_at,mfa_verified_at FROM faceaccess.auth_session
        WHERE organization_id=%s AND session_id=%s""", (org, sid)).fetchone()
    for minutes in (5, 15):
        deadline = f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '16 minutes',
            mfa_verified_at=clock_timestamp()-make_interval(mins=>%s)+interval '3 seconds'
            WHERE organization_id=%s AND session_id=%s RETURNING mfa_verified_at+make_interval(mins=>%s) AS deadline""",
            (minutes, org, sid, minutes)).fetchone()["deadline"]
        f.call("access-plans/list", prefix="Maximum")

        def cross_deadline():
            require(f.observer.execute("SELECT clock_timestamp()<%s AS fresh", (deadline,)).fetchone()["fresh"],
                    "MFA deadline passed before the observed wait")
            wait_for_clock(f.observer, deadline)

        if minutes == 5:
            waiter = lambda: change(f, "access-plans/create", 403, **plan_fields("Too late"))
        else:
            waiter = lambda: f.call("subscriptions/list", 403, after=0)
        race(org, waiter, before_release=cross_deadline, application_pattern="runtime_subscription_admin_%")
        f.observer.execute("UPDATE faceaccess.auth_session SET created_at=%s,mfa_verified_at=%s WHERE organization_id=%s AND session_id=%s",
                           (*original.values(), org, sid))
    expiry = int(time.time()) + 3
    claims = jwt.decode(f.token, options={"verify_signature": False})
    token = jwt.encode(dict(claims, iat=expiry-3, exp=expiry), f.clients["signing_key"],
                       algorithm="EdDSA", headers={"typ": "faceaccess-admin+jwt"})

    def cross_jwt():
        require(time.time() < expiry, "JWT deadline passed before the observed wait")
        while time.time() < expiry:
            time.sleep(.02)

    race(org, lambda: f.call("access-plans/list", 403, bearer=token), before_release=cross_jwt,
         application_pattern="runtime_subscription_admin_%")
    print("49.2 passed: live five- and fifteen-minute MFA and JWT cutoffs at observed lock waits", flush=True)


def faults_and_authority(f, port, admin, pg_bin, binding):
    request, marker = uuid4(), "Fault " + uuid4().hex
    arguments = dict(plan_fields(marker), request_id=str(request))
    change_db(port, admin, pg_bin, f.directory, lambda: f.call("access-plans/create", 503, **arguments))
    observer = f.stack.enter_context(connect(port, admin, "accept492_reconnect", autocommit=True))
    require(f.call("access-plans/list", prefix=marker)["items"] == [] and
            not observer.execute("SELECT audit_log_id FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s",
                                 (f.org, request)).fetchone(), "Outage left a partial plan or receipt")
    saved = f.call("access-plans/create", 201, **arguments)
    f.call("access-plans/create", 403, **arguments)
    receipts = observer.execute("""SELECT actor_user_id,target_id,outcome,metadata FROM faceaccess.audit_log
        WHERE organization_id=%s AND request_id=%s ORDER BY audit_log_id""", (f.org, request)).fetchall()
    require(len(receipts) == 2 and receipts[0]["actor_user_id"] == f.subject.user_id and receipts[0]["target_id"] == saved["plan_id"]
            and receipts[0]["outcome"] == "SUCCESS" and receipts[1]["outcome"] == "DENIED"
            and receipts[1]["target_id"] is None and receipts[1]["metadata"] == {"reason": "not_authorized"},
            "Recovery or replay left unexpected audit receipts")

    def remove_capability():
        observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code='manage_subscriptions'",
                         (f.org, f.roles["Administrator"]))

    Fixture(port, observer, None).race(f.org, lambda: f.call("subscriptions/list", 403),
        before_release=remove_capability, application_pattern="runtime_subscription_admin_%")
    require(observer.execute("SELECT revoked_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s",
                             (f.org, binding[1])).fetchone()["revoked_at"], "Capability change left prior session live")
    # Isolate the capability check from revocation with a separate, disposable MFA-marked session fixture.
    sid = fixture_family(observer, f.org, f.subject.user_id, "PASSWORD_TOTP")
    now = int(time.time())
    token = AdminTokens(f.clients["signing_key"]).issue({"org": f.org, "user": f.subject.user_id, "sid": sid, "iat": now, "exp": now+100})
    f.call("access-plans/get", bearer=token, plan_id=saved["plan_id"])
    f.call("subscriptions/list", 403, bearer=token)
    f.subscription_channel.close()
    f.call("access-plans/get", 503, bearer=token, plan_id=saved["plan_id"])
    f.call("facilities/locations/list", bearer=token)
    f.request("logout", {"organization": f.org}, cookie=f.refresh, status=204)
    f.call("probe", 403)
    audit = json.dumps(observer.execute("SELECT row_to_json(a)::text AS receipt FROM faceaccess.audit_log a").fetchall())
    absent((marker, f.phrase, f.phc, f.token, token, f.refresh.split("=", 1)[1]),
           audit + (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("49.2 passed: database recovery, unavailable worker, separate capability, rollback/replay evidence and redaction", flush=True)


def run(port, admin, pg_bin):
    def acceptance(f, binding, uid):
        validation_and_privileges(f, port, binding, uid)
        validity_boundaries(f, port, uid)
        concurrent_changes(f, port, binding, uid)
        authorization_boundaries(f, port, binding)
        faults_and_authority(f, port, admin, pg_bin, binding)
        print("49.2 passed: historical preservation, late renewal audit rollback and Step 44–48 compatibility", flush=True)

    exercise_contract(port, admin, acceptance=acceptance)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"49.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"49.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"49.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
