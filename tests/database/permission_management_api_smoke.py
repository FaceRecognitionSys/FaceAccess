"""Focused Step 50.1 permission and schedule checks on the disposable cluster."""

import sys
import traceback
from datetime import datetime, time, timedelta
from uuid import uuid4

import jwt
import psycopg

from activation_concurrency import connect, require
from administrator_login_acceptance import audit_failure
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture
from user_management_smoke import UserChecks

_UNBOUNDED = dict(start_at=None, end_at=None, start_time=None, end_time=None)


def scoped_owner(port, admin, org):
    conn = connect(port, admin, "permission_smoke_scope")
    try:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (org,))
        conn.execute("SET LOCAL ROLE faceaccess_permission_admin_owner")
    except BaseException:
        conn.close()
        raise
    return conn


def schedule_checks(port, admin, org):
    with scoped_owner(port, admin, org) as conn:
        for instant, start, end, zone, expected in (
            ("2026-11-01T05:30:00Z", "01:15", "01:45", "America/New_York", True),
            ("2026-11-01T06:30:00Z", "01:15", "01:45", "America/New_York", True),
            ("2026-03-08T06:59:59.999999Z", "02:00", "03:00", "America/New_York", False),
            ("2026-03-08T07:00:00Z", "02:00", "03:00", "America/New_York", False),
            ("2026-01-02T14:00:00Z", "09:00", "10:00", "America/New_York", True),
            ("2026-01-02T15:00:00Z", "09:00", "10:00", "America/New_York", False),
            ("2026-01-02T03:00:00Z", "22:00", "06:00", "America/New_York", True),
            ("2026-01-02T10:59:59.999999Z", "22:00", "06:00", "America/New_York", True),
            ("2026-01-02T11:00:00Z", "22:00", "06:00", "America/New_York", False),
            ("2026-01-02T11:00:00Z", None, None, "EST", False),
        ):
            matched = conn.execute("SELECT faceaccess_auth_internal.permission_schedule_matches(%s,%s,%s,%s) AS matched", (
                datetime.fromisoformat(instant), zone, time.fromisoformat(start) if start else None,
                time.fromisoformat(end) if end else None,
            )).fetchone()["matched"]
            require(matched is expected, "Overnight, daylight-saving or invalid zone evaluation differed")
        conn.rollback()


def run(port, admin, *, acceptance=None):
    with api_fixture(port, admin, facilities=True, subscriptions=True, permissions=True) as f:
        org, db = f.org, f.observer
        claims = jwt.decode(f.token, options={"verify_signature": False})
        fixtures = UserChecks(port, db, (org, int(claims["sid"]), f.subject.user_id, claims["exp"]))
        call = f.call

        def change(path, status=200, **fields):
            return call(path, status, request_id=str(uuid4()), **fields)

        def permission(operation, status=200, **fields):
            return change("access-permissions/" + operation, status, **fields)

        for role, query in (
            ("permission_admin", "SELECT * FROM faceaccess.permission"),
            ("permission_admin", "SELECT secret_hash FROM faceaccess.user_credential"),
            ("permission_admin", "SET ROLE faceaccess_permission_admin_owner"),
            ("permission_admin", "SELECT faceaccess.set_tenant_context(1)"),
            ("permission_admin", "SELECT faceaccess_auth_internal.permission_applies(1,1,1,now())"),
            ("subscription_admin", "SELECT faceaccess_api.admin_permission_read(1,1,1,1,NULL,0,NULL,NULL,NULL,NULL,NULL)"),
        ):
            permission_denied(port, role, query)
        call("roles/list")
        call("access-permissions/list", 403, bearer=None)
        call("access-permissions/list", 403, organization=f.foreign.organization_id)
        uid, member, outsider = [change("users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                                 last_name="Permission", username=name)["user_id"] for name in ("direct", "member", "outsider")]
        site = change("facilities/locations/create", 201, name="Fixture", address="Synthetic", time_zone="America/New_York")
        zone = change("facilities/zones/create", 201, name="Fixture", description=None, location_id=site["location_id"])
        zid = zone["zone_id"]
        point = change("facilities/access-points/create", 201, name="Entry", type="GATE", zone_id=zid)
        pid = point["access_point_id"]
        plan = change("access-plans/create", 201, name="Fixture", duration_days=None, description=None, price=None, currency_code=None)
        plan_id = plan["plan_id"]
        foreign_site = fixtures.row("""INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
            VALUES(%s,'Foreign','Synthetic','UTC',clock_timestamp()) RETURNING location_id""", f.foreign.organization_id)["location_id"]
        foreign_zone = fixtures.row("""INSERT INTO faceaccess.zone(organization_id,location_id,name,updated_at)
            VALUES(%s,%s,'Foreign',clock_timestamp()) RETURNING zone_id""", f.foreign.organization_id, foreign_site)["zone_id"]
        permission("create", 403, zone_id=foreign_zone, user_id=uid, **_UNBOUNDED)
        permission("create", 422, zone_id=zid, user_id=uid, plan_id=plan_id, **_UNBOUNDED)
        permission("create", 422, zone_id=zid, user_id=uid, **dict(_UNBOUNDED, start_time="24:00", end_time="01:00"))
        call("access-permissions/list", 422, user_id=uid, plan_id=plan_id)
        scheduled = dict(_UNBOUNDED, start_time="22:00", end_time="06:00")
        grant = permission("create", 201, zone_id=zid, user_id=uid, **_UNBOUNDED)
        plan_grant = permission("create", 201, zone_id=zid, plan_id=plan_id, **scheduled)
        gid = grant["permission_id"]
        require(call("access-permissions/get", permission_id=gid) == grant and grant["period_state"] == "CURRENT"
                and call("access-permissions/list", zone_id=zid, plan_id=plan_id)["items"] == [plan_grant],
                "Permission lookup, list or period state differed")
        schedule_checks(port, admin, org)

        # January standard time makes 03:00 UTC the inclusive 22:00 start in this fixture's zone.
        probe = datetime.fromisoformat(f"{datetime.now().year + 1}-01-02T03:00:00+00:00")

        def eligible(user, at=probe):
            with scoped_owner(port, admin, org) as conn:
                allowed = conn.execute("SELECT faceaccess_auth_internal.permission_applies(%s,%s,%s,%s) AS allowed",
                                       (org, user, zid, at)).fetchone()["allowed"]
                conn.rollback()
                return allowed

        require(eligible(uid) and not eligible(member), "Direct grant or missing subscription evaluated incorrectly")
        for subject in (uid, member):
            change("subscriptions/create", 201, user_id=subject, plan_id=plan_id)
        require(eligible(uid) and eligible(member) and not eligible(outsider)
                and not eligible(member, probe+timedelta(hours=8)), "Plan contribution or exclusive overnight end differed")

        device = fixtures.row("""INSERT INTO faceaccess.device(organization_id,access_point_id,name,device_type)
            VALUES(%s,%s,'Fixture','GATE_CONTROLLER') RETURNING device_id""", org, pid)["device_id"]

        def resource(subject):
            log_id = fixtures.row("""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
                location_time_zone,result,authentication_method,liveness_result)
                VALUES(%s,%s,%s,%s,clock_timestamp(),'America/New_York','GRANTED','FACE','PASSED') RETURNING access_log_id""",
                org, subject, pid, uuid4())["access_log_id"]
            return pid, device, log_id, None, None, None

        direct_resource, member_resource, other_resource = (resource(subject) for subject in (uid, member, outsider))
        automatic = fixtures.command(uid, direct_resource)
        manual = fixtures.command(uid, direct_resource, source="MANUAL")
        close = fixtures.command(uid, direct_resource, kind="CLOSE")
        stop = fixtures.command(uid, direct_resource, kind="STOP")
        acknowledged = fixtures.command(uid, direct_resource, status="ACKNOWLEDGED")
        other = fixtures.command(outsider, other_resource)
        plan_open = fixtures.command(member, member_resource)
        emergency = fixtures.row("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,device_id,gate_command_id,
            event_id,event_type,severity,occurred_at) VALUES(%s,%s,%s,%s,%s,'EMERGENCY_EGRESS','INFO',clock_timestamp()) RETURNING gate_event_id""",
            org, pid, device, close, uuid4())["gate_event_id"]

        request = str(uuid4())
        starts, ends = probe - timedelta(hours=12), probe + timedelta(hours=12)
        update = dict(_UNBOUNDED, request_id=request, permission_id=gid, expected_updated_at=grant["updated_at"],
                      start_at=starts.isoformat(), end_at=ends.isoformat())
        with audit_failure(db, "admin_permission_update"):
            call("access-permissions/update", 503, **update)
        require(call("access-permissions/get", permission_id=gid) == grant and fixtures.command_status(automatic) == "PENDING",
                "Late audit failure left a grant or command change")
        changed = call("access-permissions/update", **update)
        call("access-permissions/update", 403, **update)
        require(changed["end_at"] is not None and fixtures.command_status(automatic) == "CANCELLED"
                and fixtures.command_status(plan_open) == "PENDING", "Direct edit did not scope cancellation")
        plan_suspended = permission("suspend", permission_id=plan_grant["permission_id"], expected_updated_at=plan_grant["updated_at"])
        require(plan_suspended["period_state"] == "SUSPENDED" and fixtures.command_status(plan_open) == "CANCELLED"
                and eligible(uid) and not eligible(member), "Suspension did not preserve the alternate direct grant")
        require(not eligible(uid, starts-timedelta(microseconds=1)) and eligible(uid, starts)
                and eligible(uid, ends-timedelta(microseconds=1)) and not eligible(uid, ends), "Absolute validity was not half-open")
        revoked = permission("revoke", permission_id=gid, expected_updated_at=changed["updated_at"])
        require(revoked["status"] == "REVOKED" and not eligible(uid)
                and call("access-permissions/get", permission_id=gid) == revoked, "Revocation retained eligibility or lost history")
        expired = permission("create", 201, zone_id=zid, user_id=outsider,
                             **dict(_UNBOUNDED, start_at="2025-01-01T00:00:00Z", end_at="2025-01-02T00:00:00Z"))
        require(expired["period_state"] == "EXPIRED" and expired["status"] == "ACTIVE", "Expiry rewrote the grant")
        require(all(fixtures.command_status(cmd) == "PENDING" for cmd in (manual, close, stop, other))
                and fixtures.command_status(acknowledged) == "ACKNOWLEDGED"
                and fixtures.row("SELECT gate_event_id FROM faceaccess.gate_event WHERE organization_id=%s AND gate_event_id=%s", org, emergency)
                and fixtures.row("SELECT user_id FROM faceaccess.access_log WHERE organization_id=%s AND access_log_id=%s",
                                 org, direct_resource[2])["user_id"] == uid, "Permission changes touched safety or history")
        audit = fixtures.row("""SELECT actor_user_id,metadata FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s
            AND outcome='SUCCESS'""", org, request)
        require(audit == {"actor_user_id": f.subject.user_id, "metadata": {"fields": ["start_at", "end_at"], "zone_id": zid,
                "user_id": uid, "plan_id": None, "previous_status": "ACTIVE", "status": "ACTIVE", "opens_cancelled": 1}},
                "Grant change did not produce the expected protected receipt")

        change("facilities/zones/deactivate", zone_id=zid, expected_updated_at=zone["updated_at"])
        permission("create", 403, zone_id=zid, user_id=uid, **_UNBOUNDED)
        tables = fixtures.row("""SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS forced FROM pg_class
            WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' AND relname<>'schema_migrations'""")
        require(tables == {"n": 23, "forced": True}, "Application relations or forced RLS changed")
        if acceptance is not None:
            acceptance(f, fixtures, uid)
            return
        db.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '6 minutes',
            mfa_verified_at=clock_timestamp()-interval '5 minutes 1 second' WHERE organization_id=%s AND session_id=%s""",
            (org, int(claims["sid"])))
        call("access-permissions/list")
        permission("revoke", 403, permission_id=plan_grant["permission_id"], expected_updated_at=plan_suspended["updated_at"])
        print("50.1 passed: protected HTTPS, schedules and DST, additive grants, scoped cancellation, safety, MFA and audit rollback", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"50.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"50.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"50.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
