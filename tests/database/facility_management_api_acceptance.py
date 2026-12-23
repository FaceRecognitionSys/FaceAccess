"""Consolidated Step 48.2 acceptance using the existing facilities HTTPS fixture."""

import json
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

import jwt
import psycopg

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_acceptance import Fixture
from facility_management_api_smoke import run as exercise_contract
from role_administration_acceptance import expect_error
from role_administration_smoke import permission_denied
from user_management_smoke import revision


def facility(f, path, status=200, **fields):
    return f.call("facilities/" + path, status, **fields)


def change(f, path, status=200, **fields):
    return facility(f, path, status, request_id=str(uuid4()), **fields)


def validation_and_privileges(f, checks):
    for path, fields in (
        ("locations/list", {"after": -1}), ("locations/list", {"after": 2**63}),
        ("locations/list", {"prefix": "\n"}), ("locations/list", {"location_id": 1}),
        ("zones/list", {"effective_active": "false"}), ("zones/get", {"zone_id": True}),
        ("access-points/get", {"access_point_id": "1"}),
        ("locations/create", {"name": " ", "address": "Synthetic", "time_zone": "UTC", "request_id": str(uuid4())}),
        ("locations/create", {"name": "Facility", "address": "x"*256, "time_zone": "UTC", "request_id": str(uuid4())}),
        ("locations/create", {"name": "Facility", "address": "Synthetic", "time_zone": "EST", "request_id": str(uuid4())}),
        ("locations/create", {"name": "Facility", "address": "Synthetic", "time_zone": "UTC", "request_id": str(uuid4()), "is_active": False}),
        ("locations/create", {"name": "Facility", "address": "Synthetic", "time_zone": "UTC", "request_id": str(UUID(int=0))}),
        ("locations/deactivate", {"location_id": 1, "expected_updated_at": "2026-01-01T00:00:00", "request_id": str(uuid4())}),
    ):
        facility(f, path, 422, **fields)
    hardware_field, _ = f.request("facilities/access-points/create", {
        "organization": f.org, "zone_id": 1, "name": "Facility", "type": "GATE",
        "status": "OPEN", "request_id": str(uuid4()),
    }, token=f.token, status=422)
    require(hardware_field == {"status": "denied"}, "Fixture exposed hardware-status validation details")
    headers = {"Origin": f.origin, "Content-Type": "application/json", "X-FaceAccess-Activation": "1", "Authorization": "Bearer " + f.token}
    for status, body, supplied in (
        (403, json.dumps({"organization": f.org}).encode(), dict(headers, Origin="https://other.example.invalid")),
        (422, b'{"invalid":', headers), (413, b" " * 8193, headers),
    ):
        try:
            with urlopen(Request(f.origin + "/admin/facilities/locations/list", body, supplied), context=f.context, timeout=10):
                raise AssertionError("Invalid facilities request succeeded")
        except HTTPError as response:
            require(response.code == status and response.headers["Cache-Control"] == "no-store"
                    and json.load(response) == {"status": "denied"}, "Unexpected HTTPS rejection")

    for kind, table, column in (("locations", "location", "location_id"), ("zones", "zone", "zone_id"),
                                ("access-points", "access_point", "access_point_id")):
        # The previous workflow created a complete disabled hierarchy to use as pagination parents.
        if table == "location":
            columns, values = "name,address,time_zone", "'Page_'||g,repeat('字',255),'UTC'"
            fields = {}
        else:
            parent = "location" if table == "zone" else "zone"
            parent_id = checks.row(f"SELECT {parent}_id FROM faceaccess.{parent} WHERE organization_id=%s ORDER BY {parent}_id LIMIT 1", f.org)
            fields = parent_id
            extras = "" if table == "zone" else ",type"
            extra_values = "" if table == "zone" else ",'DOOR'"
            columns, values = f"{parent}_id,name{extras}", f"%s,'Page_'||g{extra_values}"
        f.observer.execute(f"""INSERT INTO faceaccess.{table}(organization_id,{columns},updated_at)
            SELECT %s,{values},clock_timestamp() FROM generate_series(1,51) g""", (f.org, *fields.values()))
        first = facility(f, kind + "/list", prefix="PAGE_", **fields)
        second = facility(f, kind + "/list", prefix="PAGE_", after=first["next_after"], **fields)
        ids = [row[column] for row in first["items"] + second["items"]]
        require(len(first["items"]) == 50 and len(second["items"]) == 1 and second["next_after"] is None
                and ids == sorted(set(ids)) and first["next_after"] == ids[49], "Facility pagination or literal ordering differs")

    routines = f.observer.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='faceaccess_api' AND has_function_privilege('faceaccess_facility_admin',p.oid,'EXECUTE')""").fetchall()
    require(sorted(row["proname"] for row in routines) == ["admin_facility_change", "admin_facility_read"], "Unexpected facilities routine grants")
    for role, query in (
        ("facility_admin", "SELECT faceaccess_api.admin_user_get(1,1,1,1,1)"),
        ("facility_admin", "SELECT faceaccess_api.admin_role_list(1,1,1,1,0)"),
        ("facility_admin", "UPDATE faceaccess.access_point SET status='OPEN'"),
        ("facility_admin", "DELETE FROM faceaccess.location"),
        ("login_session", "SELECT faceaccess_api.admin_facility_read(1,1,1,1,'location',NULL,0,NULL,NULL,NULL)"),
    ):
        permission_denied(checks.port, role, query)
    with connect(checks.port, SERVICE_LOGINS["facility_admin"], "accept482_context") as conn:
        tail = ("location", None, 0, None, None, None)
        require(api(conn, "admin_facility_read", (*checks.binding, *tail))["admin_facility_read"] is not None,
                "Authorized database worker could not read")
        conn.commit()
        require(conn.execute("SELECT nullif(current_setting('app.organization_id',true),'') AS scope").fetchone()["scope"] is None,
                "Worker connection leaked tenant context")
        require(api(conn, "admin_facility_read", (f.foreign.organization_id, *checks.binding[1:], *tail))["admin_facility_read"] is None,
                "Foreign tenant accepted a mismatched session")
    print("48.2 passed: all 15 endpoints through the shared fixture, strict HTTPS validation, three bounded rosters and restricted tenant scope", flush=True)


def observed_commit(f, checks, arguments, follower):
    """Observe an authenticated HTTPS request blocked by a separate facility writer."""
    with connect(checks.port, SERVICE_LOGINS["facility_admin"], "accept482_leader") as leader, ThreadPoolExecutor(max_workers=1) as pool:
        staged = api(leader, "admin_facility_change", (*checks.binding, *arguments))["admin_facility_change"]
        require(staged is not None, "Concurrent writer did not stage")
        pending = pool.submit(follower)
        try:
            limit = time.monotonic() + 3
            while not checks.row("""SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name='runtime_facility_admin_441'
                AND wait_event='advisory' AND %s=ANY(pg_blocking_pids(pid))) AS waiting""", leader.info.backend_pid)["waiting"]:
                require(time.monotonic() < limit, "HTTPS request did not wait for the independent facility transaction")
                time.sleep(.02)
            leader.commit()
        finally:
            leader.rollback()
        pending.result(timeout=8)
        return staged


def schedules_and_concurrency(f, checks):
    location = change(f, "locations/create", 201, name="Concurrent", address="Synthetic", time_zone="UTC")
    lid = location["location_id"]
    zone = change(f, "zones/create", 201, location_id=lid, name="Target zone", description=None)
    sibling = change(f, "zones/create", 201, location_id=lid, name="Sibling zone", description=None)
    zid = zone["zone_id"]

    def point_with_open(zone_id):
        point = change(f, "access-points/create", 201, zone_id=zone_id, name="Entry", type="DOOR")
        pid = point["access_point_id"]
        device = checks.row("""INSERT INTO faceaccess.device(organization_id,access_point_id,name,device_type)
            VALUES(%s,%s,'Concurrent fixture','GATE_CONTROLLER') RETURNING device_id""", f.org, pid)["device_id"]
        command = checks.command(f.subject.user_id, (pid, device, None, None, None, None), source="MANUAL")
        return point, command

    plan = checks.row("""INSERT INTO faceaccess.access_plan(organization_id,name,updated_at)
        VALUES(%s,'Test schedule',clock_timestamp()) RETURNING plan_id""", f.org)["plan_id"]
    # A future overnight daily grant blocks a time-zone change. A current all-day grant has no wall-clock dependency.
    future = checks.row("""INSERT INTO faceaccess.permission(organization_id,plan_id,zone_id,start_at,start_time,end_time,updated_at)
        VALUES(%s,%s,%s,clock_timestamp()+interval '1 day','22:00','06:00',clock_timestamp()) RETURNING permission_id""",
        f.org, plan, zid)["permission_id"]
    f.observer.execute("""INSERT INTO faceaccess.permission(organization_id,plan_id,zone_id,updated_at)
        VALUES(%s,%s,%s,clock_timestamp())""", (f.org, plan, zid))
    fields = {"location_id": lid, "expected_updated_at": location["updated_at"], "name": "Time-zone update",
              "address": "Synthetic", "time_zone": "Europe/London"}
    change(f, "locations/update", 403, **fields)
    f.observer.execute("""UPDATE faceaccess.permission SET start_at=clock_timestamp()-interval '2 days',
        end_at=clock_timestamp()-interval '1 day' WHERE organization_id=%s AND permission_id=%s""", (f.org, future))
    location = change(f, "locations/update", **fields)
    require(location["time_zone"] == "Europe/London", "Expired daily and current all-day grants blocked a valid time-zone change")
    point, target_open = point_with_open(zid)
    sibling_point, sibling_open = point_with_open(sibling["zone_id"])
    revision_id = uuid4()
    moved = observed_commit(f, checks,
        ("location", "update", revision_id, lid, revision(location), None, "Committed", "Synthetic", "Europe/London", None),
        lambda: change(f, "locations/update", 403, **dict(fields, expected_updated_at=location["updated_at"], name="Stale")))
    require(facility(f, "locations/get", location_id=lid) == moved and moved["name"] == "Committed",
            "Stale HTTPS write replaced a committed revision")
    require(checks.command_status(target_open) == "PENDING" and checks.command_status(sibling_open) == "PENDING",
            "Name-only edit unexpectedly cancelled entry")
    retired = observed_commit(f, checks,
        ("zone", "deactivate", uuid4(), zid, revision(zone), None, None, None, None, None),
        lambda: change(f, "access-points/create", 403, zone_id=zid, name="Late child", type="DOOR"))
    blocked = facility(f, "access-points/get", access_point_id=point["access_point_id"])
    require(not retired["is_active"] and blocked["is_active"] and not blocked["effective_active"]
            and checks.command_status(target_open) == "CANCELLED"
            and facility(f, "access-points/get", access_point_id=sibling_point["access_point_id"])["effective_active"]
            and checks.command_status(sibling_open) == "PENDING", "Zone retirement leaked eligibility or cancelled an unrelated branch")

    with connect(checks.port, SERVICE_LOGINS["facility_admin"], "accept482_rollback") as conn:
        result = api(conn, "admin_facility_change", (*checks.binding, "location", "deactivate", uuid4(), lid,
                     revision(moved), None, None, None, None, None))["admin_facility_change"]
        require(result is not None, "Explicit rollback fixture could not stage retirement")
        conn.rollback()
    require(facility(f, "locations/get", location_id=lid) == moved and checks.command_status(sibling_open) == "PENDING",
            "Explicit rollback left a facility or command change")
    print("48.2 passed: time-zone dependency edges, observed concurrent writes, inherited entry denial, scoped OPEN cancellation and rollback", flush=True)
    return moved


def authorization(f, checks, profile):
    org, sid, _, _ = checks.binding
    race = Fixture(checks.port, f.observer, None).race
    original = checks.row("SELECT created_at,mfa_verified_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s", org, sid)
    for minutes in (5, 15):
        f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '16 minutes',
            mfa_verified_at=clock_timestamp()-make_interval(mins=>%s)+interval '3 seconds'
            WHERE organization_id=%s AND session_id=%s""", (minutes, org, sid))
        facility(f, "locations/get", location_id=profile["location_id"])

        def cross_deadline():
            remaining = checks.row("""SELECT extract(epoch FROM (mfa_verified_at+make_interval(mins=>%s)-clock_timestamp())) AS remaining
                FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s""", minutes, org, sid)["remaining"]
            require(0 < remaining < 4, "MFA deadline did not cross an observed lock wait")
            time.sleep(float(remaining) + .05)

        if minutes == 5:
            def waiting():
                return change(f, "locations/update", 403, location_id=profile["location_id"], expected_updated_at=profile["updated_at"],
                              name="Too late", address=profile["address"], time_zone=profile["time_zone"])
        else:
            def waiting():
                return facility(f, "locations/list", 403)
        race(org, waiting, before_release=cross_deadline, application_pattern="runtime_facility_admin_%")
        f.observer.execute("UPDATE faceaccess.auth_session SET created_at=%s,mfa_verified_at=%s WHERE organization_id=%s AND session_id=%s",
                           (*original.values(), org, sid))
    claims = jwt.decode(f.token, options={"verify_signature": False})
    expiry = int(time.time()) + 3
    short = jwt.encode(dict(claims, iat=expiry-3, exp=expiry), f.clients["signing_key"],
                       algorithm="EdDSA", headers={"typ": "faceaccess-admin+jwt"})

    def wait_jwt():
        require(time.time() < expiry, "JWT expired before the lock wait was observed")
        while time.time() < expiry:
            time.sleep(.02)

    race(org, lambda: facility(f, "locations/list", 403, bearer=short), before_release=wait_jwt,
         application_pattern="runtime_facility_admin_%")
    require(facility(f, "locations/get", location_id=profile["location_id"]) == profile, "Expired mutation changed facility")
    print("48.2 passed: five- and fifteen-minute MFA cutoffs and JWT expiry at observed advisory waits", flush=True)


def outages_and_authority(f, checks, admin, pg_bin, profile):
    org, sid, _, _ = checks.binding
    request = uuid4()
    new_name = "Fault " + uuid4().hex
    update = {"location_id": profile["location_id"], "request_id": str(request), "expected_updated_at": profile["updated_at"],
              "name": new_name, "address": profile["address"], "time_zone": profile["time_zone"]}
    change_db(checks.port, admin, pg_bin, f.directory, lambda: facility(f, "locations/update", 503, **update))
    observer = f.stack.enter_context(connect(checks.port, admin, "accept482_reconnect", autocommit=True))
    f.observer = checks.observer = observer
    require(facility(f, "locations/get", location_id=profile["location_id"]) == profile and
            not checks.row("SELECT audit_log_id FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s", org, request),
            "Unreachable database left a mutation or audit")
    require(facility(f, "locations/update", **update)["name"] == new_name, "Retry after database recovery failed")
    facility(f, "locations/update", 403, **update)
    audit = observer.execute("""SELECT target_id,outcome,metadata FROM faceaccess.audit_log
        WHERE organization_id=%s AND request_id=%s ORDER BY audit_log_id""", (org, request)).fetchall()
    require(len(audit) == 2 and audit[0] == {"target_id": profile["location_id"], "outcome": "SUCCESS",
            "metadata": {"fields": ["name"], "previous_active": True, "active": True, "opens_cancelled": 0}}
            and audit[1] == {"target_id": None, "outcome": "DENIED", "metadata": {"reason": "not_authorized"}},
            "Mutation receipt lacked exact metadata or replay denial")
    with connect(checks.port, observer.info.user, "accept482_audit_shape") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        conn.execute("SET LOCAL ROLE faceaccess_facility_admin_owner")
        expect_error(lambda: conn.execute("""INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,
            target_type,target_id,outcome,request_id,metadata) VALUES(%s,'USER',%s,'admin_facility_update','location',%s,
            'SUCCESS',%s,'{"fields":["name"],"previous_active":true,"active":true,"opens_cancelled":"0"}')""",
            (org, f.subject.user_id, profile["location_id"], uuid4())), "42501")
        conn.rollback()

    role = f.roles["Administrator"]
    def remove_capability():
        observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code='manage_locations'",
                         (org, role))

    Fixture(checks.port, observer, None).race(org, lambda: facility(f, "locations/list", 403),
        before_release=remove_capability, application_pattern="runtime_facility_admin_%")
    require(checks.row("SELECT revoked_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s", org, sid)["revoked_at"],
            "Capability removal did not invalidate the existing session")
    observer.execute("INSERT INTO faceaccess.role_capability(organization_id,role_id,capability_code) VALUES(%s,%s,'manage_locations')", (org, role))
    facility(f, "locations/list", 403)

    f.facility_channel.close()
    facility(f, "locations/list", 503)
    f.request("logout", {"organization": org}, cookie=f.refresh, status=204)
    f.call("probe", 403)
    receipt_text = json.dumps(observer.execute("SELECT row_to_json(a)::text AS receipt FROM faceaccess.audit_log a").fetchall())
    absent((new_name, f.phrase, f.phc, f.token, f.refresh.split("=", 1)[1]), receipt_text +
           (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("48.2 passed: real database outage and recovery, worker channel failure, capability revocation, audit shape, replay and redaction", flush=True)


def run(port, admin, pg_bin):
    def acceptance(f, checks):
        validation_and_privileges(f, checks)
        profile = schedules_and_concurrency(f, checks)
        authorization(f, checks, profile)
        outages_and_authority(f, checks, admin, pg_bin, profile)
        print("48.2 passed: atomic cancellation, CLOSE/STOP and egress history, and Step 44–47 compatibility", flush=True)

    exercise_contract(port, admin, acceptance=acceptance)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"48.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"48.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"48.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
