"""Consolidated Step 50.2 acceptance through protected HTTPS and disposable PostgreSQL."""

import json
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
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
from permission_management_api_smoke import _UNBOUNDED, run as exercise_contract, scoped_owner
from role_administration_smoke import fixture_family, fixture_user, permission_denied
from subscription_management_api_acceptance import wait_for_clock
from user_management_smoke import revision


def change(f, path, status=200, **fields):
    return f.call(path, status, request_id=str(uuid4()), **fields)


def grant(f, operation, status=200, **fields):
    return change(f, "access-permissions/" + operation, status, **fields)


def eligible(f, checks, subject, zone, moment):
    with scoped_owner(checks.port, f.observer.info.user, f.org) as conn:
        result = conn.execute("SELECT faceaccess_auth_internal.permission_applies(%s,%s,%s,%s) AS allowed",
                              (f.org, subject, zone, moment)).fetchone()["allowed"]
        conn.rollback()
        return result


def validation(f, checks, uid):
    for route, fields in (
        ("list", {"after": -1}), ("list", {"after": 2**63}), ("list", {"zone_id": "1"}),
        ("list", {"status": "CURRENT"}), ("list", {"period_state": "ACTIVE"}),
        ("get", {"permission_id": True}), ("get", {"permission_id": 0}),
        ("update", dict(_UNBOUNDED, permission_id=1, expected_updated_at="2026-01-01T00:00:00", request_id=str(uuid4()))),
        ("create", dict(_UNBOUNDED, zone_id=1, user_id=uid, request_id=str(UUID(int=0)))),
        ("create", dict(_UNBOUNDED, zone_id=1, user_id=uid, start_time="01:00", request_id=str(uuid4()))),
        ("create", dict(_UNBOUNDED, zone_id=1, user_id=uid, start_time="01:00", end_time="01:00", request_id=str(uuid4()))),
        ("create", dict(_UNBOUNDED, zone_id=1, user_id=uid, start_time="01:00Z", end_time="02:00", request_id=str(uuid4()))),
        ("create", dict(_UNBOUNDED, zone_id=1, user_id=uid, end_at="infinity", request_id=str(uuid4()))),
    ):
        result, _ = f.request("access-permissions/" + route, {"organization": f.org, **fields}, token=f.token, status=422)
        require(result == {"status": "denied"}, "Validation exposed request details")
    headers = {"Origin": f.origin, "Content-Type": "application/json", "X-FaceAccess-Activation": "1", "Authorization": "Bearer " + f.token}
    for code, body, supplied in ((403, json.dumps({"organization": f.org}).encode(), dict(headers, Origin="https://other.example.invalid")),
                                 (422, b'{"bad":', headers), (413, b" " * 8193, headers)):
        try:
            with urlopen(Request(f.origin + "/admin/access-permissions/list", body, supplied), context=f.context, timeout=10):
                raise AssertionError("Invalid permissions HTTPS request succeeded")
        except HTTPError as response:
            require(response.code == code and response.headers["Cache-Control"] == "no-store"
                    and json.load(response) == {"status": "denied"}, "Incorrect redacted HTTPS denial")

    zone = checks.row("SELECT min(zone_id) AS zid FROM faceaccess.zone WHERE organization_id=%s", f.org)["zid"]
    f.observer.execute("""INSERT INTO faceaccess.permission(organization_id,user_id,zone_id,updated_at)
        SELECT %s,%s,%s,statement_timestamp() FROM generate_series(1,51)""", (f.org, uid, zone))
    fields = dict(zone_id=zone, user_id=uid, period_state="CURRENT")
    first = f.call("access-permissions/list", **fields)
    last = f.call("access-permissions/list", after=first["next_after"], **fields)
    ids = [item["permission_id"] for item in first["items"] + last["items"]]
    require(len(first["items"]) == 50 and len(last["items"]) == 1 and last["next_after"] is None
            and ids == sorted(set(ids)) and ids[49] == first["next_after"], "Filtered permission pagination differs")

    other = checks.row("SELECT zone_id FROM faceaccess.zone WHERE organization_id=%s", f.foreign.organization_id)["zone_id"]
    foreign_role = checks.row("SELECT role_id FROM faceaccess.role WHERE organization_id=%s AND name='Visitor'", f.foreign.organization_id)["role_id"]
    foreign_user = fixture_user(f.observer, f.foreign.organization_id, foreign_role)
    foreign_permission = checks.row("""INSERT INTO faceaccess.permission(organization_id,user_id,zone_id,updated_at)
        VALUES(%s,%s,%s,statement_timestamp()) RETURNING permission_id""", f.foreign.organization_id, foreign_user, other)["permission_id"]
    f.call("access-permissions/get", 403, permission_id=foreign_permission)
    require(f.call("access-permissions/list", zone_id=other)["items"] == [], "Foreign zone filter disclosed grants")
    routines = f.observer.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='faceaccess_api' AND has_function_privilege('faceaccess_permission_admin',p.oid,'EXECUTE')""").fetchall()
    require(sorted(row["proname"] for row in routines) == ["admin_permission_change", "admin_permission_read"],
            "Permission service gained unexpected API grants")
    permission_denied(checks.port, "permission_admin", "DELETE FROM faceaccess.permission")
    permission_denied(checks.port, "permission_admin", "UPDATE faceaccess.gate_command SET status='CANCELLED'")
    with connect(checks.port, SERVICE_LOGINS["permission_admin"], "accept502_context") as conn:
        arguments = (None, 0, None, None, None, None, None)
        require(api(conn, "admin_permission_read", (*checks.binding, *arguments))["admin_permission_read"] is not None,
                "Authorized service could not read")
        conn.commit()
        require(conn.execute("SELECT nullif(current_setting('app.organization_id',true),'') AS scope").fetchone()["scope"] is None,
                "Tenant context survived transaction")
        require(api(conn, "admin_permission_read", (f.foreign.organization_id, *checks.binding[1:], *arguments))["admin_permission_read"] is None,
                "A mismatched tenant accepted the original session")
    print("50.2 passed: all six endpoints, protected HTTPS, strict validation, filtered pagination and real service boundaries", flush=True)


def location_and_zone(f):
    site = change(f, "facilities/locations/create", 201, name="Acceptance site", address="Synthetic", time_zone="America/New_York")
    zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Acceptance zone", description=None)
    return site, zone


def dependencies_and_period(f, checks, uid, site, zone):
    zid, lid = zone["zone_id"], site["location_id"]
    plan = change(f, "access-plans/create", 201, name="Acceptance plan", description=None, duration_days=None, price=None, currency_code=None)
    pid = plan["plan_id"]
    plan_grant = grant(f, "create", 201, zone_id=zid, plan_id=pid, **_UNBOUNDED)
    now = checks.row("SELECT clock_timestamp() AS now")["now"]
    require(not eligible(f, checks, uid, zid, now), "A plan grant was usable without a subscription")
    start, end = now+timedelta(days=1), now+timedelta(days=2)
    term = change(f, "subscriptions/create", 201, plan_id=pid, user_id=uid, start_at=start.isoformat(), end_at=end.isoformat())
    require(not eligible(f, checks, uid, zid, start-timedelta(microseconds=1)) and eligible(f, checks, uid, zid, start)
            and eligible(f, checks, uid, zid, end-timedelta(microseconds=1)) and not eligible(f, checks, uid, zid, end),
            "Plan contribution ignored exact subscription boundaries")
    suspended = change(f, "subscriptions/suspend", user_access_plan_id=term["user_access_plan_id"], expected_updated_at=term["updated_at"])
    require(not eligible(f, checks, uid, zid, start), "Suspended term granted access")
    change(f, "subscriptions/revoke", user_access_plan_id=term["user_access_plan_id"], expected_updated_at=suspended["updated_at"])
    retired = change(f, "access-plans/retire", plan_id=pid, expected_updated_at=plan["updated_at"])
    require(not retired["is_active"] and not eligible(f, checks, uid, zid, start), "Retired plan contributed eligibility")
    grant(f, "create", 403, zone_id=zid, plan_id=pid, **_UNBOUNDED)
    grant(f, "update", 403, permission_id=plan_grant["permission_id"], expected_updated_at=plan_grant["updated_at"],
          **dict(_UNBOUNDED, end_at=end.isoformat()))
    grant(f, "revoke", permission_id=plan_grant["permission_id"], expected_updated_at=plan_grant["updated_at"])

    # A separate subject proves ineffective grants survive suspension as history.
    target = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic", last_name="Inactive", username="inactive-probe")
    subject = target["user_id"]
    direct = grant(f, "create", 201, zone_id=zid, user_id=subject, **_UNBOUNDED)
    require(eligible(f, checks, subject, zid, now), "Active direct subject unexpectedly denied")
    change(f, "users/suspend", user_id=subject, expected_updated_at=target["updated_at"])
    require(not eligible(f, checks, subject, zid, now)
            and f.call("access-permissions/get", permission_id=direct["permission_id"])["status"] == "SUSPENDED",
            "Inactive subject retained permission eligibility or lost grant history")
    grant(f, "create", 403, user_id=subject, zone_id=zid, **_UNBOUNDED)

    starts = checks.row("SELECT clock_timestamp()+interval '4 seconds' AS start")["start"]
    ends = starts+timedelta(seconds=3)
    timed = grant(f, "create", 201, user_id=uid, zone_id=zid,
                  **dict(_UNBOUNDED, start_at=starts.isoformat(), end_at=ends.isoformat()))
    tid = timed["permission_id"]
    require(timed["period_state"] == "SCHEDULED", "Future grant not scheduled")
    wait_for_clock(f.observer, starts)
    require(f.call("access-permissions/get", permission_id=tid)["period_state"] == "CURRENT", "Live grant did not enter its validity interval")
    wait_for_clock(f.observer, ends)
    expired = f.call("access-permissions/get", permission_id=tid)
    require(expired["status"] == "ACTIVE" and expired["period_state"] == "EXPIRED"
            and expired["updated_at"] == timed["updated_at"], "Live expiry required a persisted status change")
    grant(f, "create", 201, user_id=uid, zone_id=zid, **_UNBOUNDED)
    f.observer.execute("UPDATE faceaccess.location SET time_zone='EST' WHERE organization_id=%s AND location_id=%s", (f.org, lid))
    require(not eligible(f, checks, uid, zid, ends), "A legacy invalid time zone granted all-day access")
    f.observer.execute("UPDATE faceaccess.location SET time_zone='America/New_York' WHERE organization_id=%s AND location_id=%s", (f.org, lid))
    require(eligible(f, checks, uid, zid, ends), "Restored facility zone did not admit an otherwise valid grant")
    print("50.2 passed: live expiry, exact subscription edges, inactive dependencies, default denial, overnight and DST fixture", flush=True)


def queue_and_concurrency(f, checks, uid, site, zone):
    zid = zone["zone_id"]
    sibling = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Separate zone", description=None)
    plan = change(f, "access-plans/create", 201, name="Retained plan", description=None, duration_days=None, price=None, currency_code=None)
    pid = plan["plan_id"]
    target = grant(f, "create", 201, zone_id=zid, plan_id=pid, **_UNBOUNDED)
    tid = target["permission_id"]
    until = checks.row("SELECT statement_timestamp()-interval '30 seconds' AS ending")["ending"]
    f.observer.execute("""INSERT INTO faceaccess.user_access_plan(organization_id,user_id,plan_id,start_at,end_at,status,updated_at)
        VALUES(%s,%s,%s,%s,%s,'REVOKED',statement_timestamp())""", (f.org, uid, pid, until-timedelta(minutes=1), until))

    def fixture_point(zone_id):
        point = change(f, "facilities/access-points/create", 201, zone_id=zone_id, name="Queue fixture", type="GATE")
        point_id = point["access_point_id"]
        device = checks.row("""INSERT INTO faceaccess.device(organization_id,access_point_id,name,device_type)
            VALUES(%s,%s,'Fixture','GATE_CONTROLLER') RETURNING device_id""", f.org, point_id)["device_id"]
        access = checks.row("""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
            location_time_zone,result,authentication_method,liveness_result)
            VALUES(%s,%s,%s,%s,%s,'America/New_York','GRANTED','FACE','PASSED') RETURNING access_log_id""",
            f.org, uid, point_id, uuid4(), until-timedelta(seconds=1))["access_log_id"]
        return point_id, device, access

    primary, separate = fixture_point(zid), fixture_point(sibling["zone_id"])

    def historical_open(resource, requested):
        point, device, access = resource
        return checks.row("""INSERT INTO faceaccess.gate_command(organization_id,access_point_id,device_id,access_log_id,
            command_id,command_type,source,status,requested_at,expires_at)
            VALUES(%s,%s,%s,%s,%s,'OPEN','AUTOMATIC','PENDING',%s,statement_timestamp()+interval '2 minutes')
            RETURNING gate_command_id""", f.org, point, device, access, uuid4(), requested)["gate_command_id"]

    inside = historical_open(primary, until-timedelta(microseconds=1))
    boundary = historical_open(primary, until)
    different_zone = historical_open(separate, until-timedelta(microseconds=1))
    request = uuid4()
    arguments = (*checks.binding, "suspend", request, tid, revision(target), None, None, None, None, None, None, None)
    with connect(checks.port, SERVICE_LOGINS["permission_admin"], "accept502_explicit_rollback") as conn:
        staged = api(conn, "admin_permission_change", arguments)["admin_permission_change"]
        require(staged is not None and staged["status"] == "SUSPENDED", "Rollback fixture could not stage the mutation")
        conn.rollback()
    require(f.call("access-permissions/get", permission_id=tid) == target and checks.command_status(inside) == "PENDING"
            and not checks.row("SELECT audit_log_id FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s", f.org, request),
            "Explicit rollback left changes or an audit receipt")

    with connect(checks.port, SERVICE_LOGINS["permission_admin"], "accept502_leader") as leader, ThreadPoolExecutor(max_workers=1) as pool:
        require(api(leader, "admin_permission_change", arguments)["admin_permission_change"] is not None,
                "Concurrent permission writer did not stage")
        pending = pool.submit(grant, f, "update", 403, permission_id=tid, expected_updated_at=target["updated_at"],
                              **dict(_UNBOUNDED, end_at=(until+timedelta(hours=12)).isoformat()))
        try:
            deadline = time.monotonic() + 3
            while not checks.row("""SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name='runtime_permission_admin_441'
                AND wait_event='advisory' AND %s=ANY(pg_blocking_pids(pid))) AS waiting""", leader.info.backend_pid)["waiting"]:
                require(time.monotonic() < deadline, "HTTPS writer did not wait on the independent transaction")
                time.sleep(.02)
            leader.commit()
        finally:
            leader.rollback()
        pending.result(timeout=8)
    stored = f.call("access-permissions/get", permission_id=tid)
    require(stored["status"] == "SUSPENDED" and checks.command_status(inside) == "CANCELLED"
            and checks.command_status(boundary) == "PENDING" and checks.command_status(different_zone) == "PENDING"
            and eligible(f, checks, uid, zid, checks.row("SELECT clock_timestamp() AS now")["now"]),
            "Retained-term matching or alternate grant preservation failed")
    receipt = checks.row("SELECT metadata FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s AND outcome='SUCCESS'",
                         f.org, request)
    require(receipt["metadata"]["opens_cancelled"] == 1, "Audit did not record exact command scope")
    print("50.2 passed: observed lock ordering, stale edit denial, historical term cancellation boundary and atomic rollback", flush=True)


def authorization(f, checks, uid, zone):
    org, sid, _, _ = checks.binding
    race = Fixture(checks.port, f.observer, None).race
    original = checks.row("SELECT created_at,mfa_verified_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s", org, sid)
    for minutes in (5, 15):
        deadline = checks.row("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '16 minutes',
            mfa_verified_at=clock_timestamp()-make_interval(mins=>%s)+interval '3 seconds'
            WHERE organization_id=%s AND session_id=%s RETURNING mfa_verified_at+make_interval(mins=>%s) AS deadline""",
            minutes, org, sid, minutes)["deadline"]
        f.call("access-permissions/list", zone_id=zone)

        def cross_deadline():
            require(checks.row("SELECT clock_timestamp()<%s AS fresh", deadline)["fresh"], "MFA expired before observed lock wait")
            wait_for_clock(f.observer, deadline)

        if minutes == 5:
            waiter = lambda: grant(f, "create", 403, zone_id=zone, user_id=uid, **_UNBOUNDED)
        else:
            waiter = lambda: f.call("access-permissions/list", 403, zone_id=zone)
        race(org, waiter, before_release=cross_deadline, application_pattern="runtime_permission_admin_%")
        f.observer.execute("UPDATE faceaccess.auth_session SET created_at=%s,mfa_verified_at=%s WHERE organization_id=%s AND session_id=%s",
                           (*original.values(), org, sid))
    expiry = int(time.time()) + 3
    claims = jwt.decode(f.token, options={"verify_signature": False})
    token = jwt.encode(dict(claims, iat=expiry-3, exp=expiry), f.clients["signing_key"], algorithm="EdDSA",
                       headers={"typ": "faceaccess-admin+jwt"})

    def wait_jwt():
        require(time.time()<expiry, "JWT expired before observed lock wait")
        while time.time()<expiry:
            time.sleep(.02)

    race(org, lambda: f.call("access-permissions/list", 403, bearer=token), before_release=wait_jwt,
         application_pattern="runtime_permission_admin_%")
    print("50.2 passed: exact live MFA and JWT cutoffs during observed advisory-lock waits", flush=True)


def failures_and_capability(f, checks, admin, pg_bin, uid, zone):
    request = str(uuid4())
    arguments = dict(_UNBOUNDED, request_id=request, user_id=uid, zone_id=zone)
    before = f.call("access-permissions/list", user_id=uid, zone_id=zone)
    change_db(checks.port, admin, pg_bin, f.directory, lambda: f.call("access-permissions/create", 503, **arguments))
    observer = f.stack.enter_context(connect(checks.port, admin, "accept502_reconnect", autocommit=True))
    f.observer = checks.observer = observer
    require(f.call("access-permissions/list", user_id=uid, zone_id=zone) == before
            and not checks.row("SELECT audit_log_id FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s", f.org, request),
            "Outage left partial state")
    saved = f.call("access-permissions/create", 201, **arguments)
    f.call("access-permissions/create", 403, **arguments)
    receipts = observer.execute("SELECT outcome,target_id,metadata FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s ORDER BY audit_log_id",
                                (f.org, request)).fetchall()
    require(len(receipts) == 2 and receipts[0]["outcome"] == "SUCCESS" and receipts[0]["target_id"] == saved["permission_id"]
            and receipts[1] == {"outcome": "DENIED", "target_id": None, "metadata": {"reason": "not_authorized"}},
            "Safe retry or duplicate denial receipt differed")

    def remove_capability():
        observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code='manage_access_permissions'",
                         (f.org, f.roles["Administrator"]))

    Fixture(checks.port, observer, None).race(f.org, lambda: f.call("access-permissions/list", 403), before_release=remove_capability,
        application_pattern="runtime_permission_admin_%")
    require(checks.row("SELECT revoked_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s",
                       f.org, checks.binding[1])["revoked_at"], "Capability change left the original session live")
    sid = fixture_family(observer, f.org, f.subject.user_id, "PASSWORD_TOTP")
    now = int(time.time())
    token = AdminTokens(f.clients["signing_key"]).issue({"org": f.org, "user": f.subject.user_id, "sid": sid, "iat": now, "exp": now+100})
    f.call("facilities/locations/list", bearer=token)
    f.call("access-permissions/list", 403, bearer=token)
    f.permission_channel.close()
    f.call("access-permissions/get", 503, bearer=token, permission_id=saved["permission_id"])
    f.call("access-plans/list", bearer=token)
    f.request("logout", {"organization": f.org}, cookie=f.refresh, status=204)
    f.call("probe", 403)
    audit = json.dumps(observer.execute("SELECT row_to_json(a)::text AS receipt FROM faceaccess.audit_log a").fetchall())
    absent((f.phrase, f.phc, f.token, token, f.refresh.split("=", 1)[1]),
           audit + (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("50.2 passed: database recovery, closed worker channel, capability revocation, protected replay and redaction", flush=True)


def run(port, admin, pg_bin):
    def acceptance(f, checks, uid):
        validation(f, checks, uid)
        site, zone = location_and_zone(f)
        dependencies_and_period(f, checks, uid, site, zone)
        queue_and_concurrency(f, checks, uid, site, zone)
        authorization(f, checks, uid, zone["zone_id"])
        failures_and_capability(f, checks, admin, pg_bin, uid, zone["zone_id"])
        print("50.2 passed: late audit rollback, safety commands, manual override and history preservation, and Step 44–49 compatibility", flush=True)

    exercise_contract(port, admin, acceptance=acceptance)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"50.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"50.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"50.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
