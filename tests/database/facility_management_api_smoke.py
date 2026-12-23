"""Focused Step 48.1 HTTPS checks on an isolated PostgreSQL cluster."""

import sys
import traceback
from uuid import uuid4

import jwt
import psycopg

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from administrator_login_acceptance import audit_failure
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture
from user_management_smoke import UserChecks


def run(port, admin, *, acceptance=None):
    with api_fixture(port, admin, facilities=True) as f:
        org, db = f.org, f.observer
        claims = jwt.decode(f.token, options={"verify_signature": False})
        binding = (org, int(claims["sid"]), f.subject.user_id, claims["exp"])
        fixture = UserChecks(port, db, binding)

        def call(resource, operation, status=200, **fields):
            return f.call(f"facilities/{resource}/{operation}", status, **fields)

        def change(resource, operation, status=200, **fields):
            return call(resource, operation, status, request_id=str(uuid4()), **fields)

        for role, query in (
            ("facility_admin", "SELECT * FROM faceaccess.location"),
            ("facility_admin", "SELECT secret_hash FROM faceaccess.user_credential"),
            ("facility_admin", "SET ROLE faceaccess_facility_admin_owner"),
            ("facility_admin", "SELECT faceaccess.set_tenant_context(1)"),
            ("user_admin", "SELECT faceaccess_api.admin_facility_read(1,1,1,1,'location',NULL,0,NULL,NULL,NULL)"),
        ):
            permission_denied(port, role, query)
        f.call("users/list")
        f.call("roles/list")
        call("locations", "list", 403, bearer=None)
        call("locations", "list", 403, organization=f.foreign.organization_id)
        change("locations", "create", 422, name="Fixture", address="Synthetic", time_zone="+03:00")
        change("locations", "create", 422, name="Fixture", address="Synthetic", time_zone="Mars/Olympus")
        with connect(port, SERVICE_LOGINS["facility_admin"], "481_sql_validation") as conn:
            result = api(conn, "admin_facility_change", (*binding, "location", "create", uuid4(), None, None, None,
                         "SQL fixture", "Synthetic", "EST", None))["admin_facility_change"]
            require(result is None, "Database accepted a time-zone abbreviation")

        location = change("locations", "create", 201, name=" Site%Fixture ", address="Synthetic", time_zone="America/New_York")
        lid = location["location_id"]
        foreign = fixture.row("""INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
            VALUES(%s,'Foreign','Synthetic','UTC',clock_timestamp()) RETURNING location_id""", f.foreign.organization_id)["location_id"]
        change("zones", "create", 403, location_id=foreign, name="Denied", description=None)
        call("locations", "get", 403, location_id=foreign)
        require(call("locations", "list", prefix="SITE%") == {"items": [location], "next_after": None},
                "Location literal search failed")
        zone = change("zones", "create", 201, location_id=lid, name="Area", description=None)
        zid = zone["zone_id"]
        point = change("access-points", "create", 201, zone_id=zid, name="Entry", type="GATE")
        pid = point["access_point_id"]
        require(point["status"] == "UNKNOWN" and point["effective_active"] and
                call("access-points", "list", zone_id=zid)["items"] == [point]
                and call("zones", "list", location_id=lid)["items"] == [zone], "Parent list or point defaults differ")
        require(call("locations", "get", location_id=lid) == location and call("zones", "get", zone_id=zid) == zone
                and call("access-points", "get", access_point_id=pid) == point, "Fixture retrieval mismatch")
        change("access-points", "update", 422, access_point_id=pid, expected_updated_at=point["updated_at"], name="Blocked", type="DOOR")
        change("zones", "update", 422, zone_id=zid, expected_updated_at=zone["updated_at"], name="Blocked", description=None, location_id=foreign)
        zone = change("zones", "update", zone_id=zid, expected_updated_at=zone["updated_at"], name="Area", description="Updated")
        point = change("access-points", "update", access_point_id=pid, expected_updated_at=point["updated_at"], name="North Entry")
        require(zone["description"] == "Updated" and point["name"] == "North Entry" and point["type"] == "GATE",
                "Scoped edit did not persist")

        device = fixture.row("""INSERT INTO faceaccess.device(organization_id,access_point_id,name,device_type)
            VALUES(%s,%s,'Fixture','GATE_CONTROLLER') RETURNING device_id""", org, pid)["device_id"]
        access = fixture.row("""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
            location_time_zone,result,authentication_method,liveness_result)
            VALUES(%s,%s,%s,%s,clock_timestamp(),'America/New_York','GRANTED','FACE','PASSED') RETURNING access_log_id""",
            org, f.subject.user_id, pid, uuid4())["access_log_id"]
        resource = (pid, device, access, None, None, None)
        opening = fixture.command(f.subject.user_id, resource, source="MANUAL")
        closer = fixture.command(f.subject.user_id, resource, kind="CLOSE", source="MANUAL")
        stopper = fixture.command(f.subject.user_id, resource, kind="STOP", source="MANUAL")
        acknowledged = fixture.command(f.subject.user_id, resource, source="MANUAL", status="ACKNOWLEDGED")
        emergency = fixture.row("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,device_id,gate_command_id,
            event_id,event_type,severity,occurred_at) VALUES(%s,%s,%s,%s,%s,'EMERGENCY_EGRESS','INFO',clock_timestamp()) RETURNING gate_event_id""",
            org, pid, device, closer, uuid4())["gate_event_id"]
        permission = fixture.row("""INSERT INTO faceaccess.permission(organization_id,user_id,zone_id,start_time,end_time,status,updated_at)
            VALUES(%s,%s,%s,'08:00','09:00','SUSPENDED',clock_timestamp()) RETURNING permission_id""",
            org, f.subject.user_id, zid)["permission_id"]
        update = {"location_id": lid, "expected_updated_at": location["updated_at"], "name": location["name"],
                  "address": location["address"], "time_zone": "Asia/Beirut"}
        change("locations", "update", 403, **update)
        require(fixture.command_status(opening) == "PENDING", "Rejected schedule edit touched command")
        db.execute("UPDATE faceaccess.permission SET status='REVOKED' WHERE organization_id=%s AND permission_id=%s", (org, permission))
        location = change("locations", "update", **update)
        require(location["time_zone"] == "Asia/Beirut" and fixture.command_status(opening) == "CANCELLED", "Time-zone edit failed to invalidate entry")
        change("locations", "update", 403, **update)

        pending = fixture.command(f.subject.user_id, resource, source="MANUAL")
        request = uuid4()
        inactive = {"location_id": lid, "expected_updated_at": location["updated_at"], "request_id": str(request)}
        with audit_failure(db, "admin_facility_deactivate"):
            call("locations", "deactivate", 503, **inactive)
        require(call("locations", "get", location_id=lid) == location and fixture.command_status(pending) == "PENDING",
                "Audit failure left a partial deactivation or cancellation")
        require(not call("locations", "deactivate", **inactive)["is_active"], "Location remained active")
        call("locations", "deactivate", 403, **inactive)
        inherited = call("access-points", "get", access_point_id=pid)
        require(inherited["is_active"] and not inherited["effective_active"] and
                call("access-points", "list", effective_active=False)["items"] == [inherited],
                "Ancestor retirement did not block descendant eligibility")
        change("access-points", "create", 403, zone_id=zid, name="Blocked", type="DOOR")
        change("zones", "update", 403, zone_id=zid, expected_updated_at=zone["updated_at"], name="Blocked", description=None)
        require(not change("access-points", "deactivate", access_point_id=pid, expected_updated_at=point["updated_at"])["is_active"]
                and not change("zones", "deactivate", zone_id=zid, expected_updated_at=zone["updated_at"])["is_active"],
                "Local retirement under an inactive ancestor failed")
        require(fixture.command_status(pending) == "CANCELLED" and fixture.command_status(closer) == "PENDING"
                and fixture.command_status(stopper) == "PENDING" and fixture.command_status(acknowledged) == "ACKNOWLEDGED"
                and fixture.row("SELECT gate_event_id FROM faceaccess.gate_event WHERE organization_id=%s AND gate_event_id=%s", org, emergency)
                and fixture.row("SELECT location_time_zone FROM faceaccess.access_log WHERE organization_id=%s AND access_log_id=%s",
                                org, access)["location_time_zone"] == "America/New_York",
                "Facility retirement touched safety, acknowledged work or historical time zone")
        audit = fixture.row("""SELECT actor_user_id,metadata FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s
            AND outcome='SUCCESS'""", org, request)
        require(audit == {"actor_user_id": f.subject.user_id, "metadata": {
            "fields": ["is_active"], "previous_active": True, "active": False, "opens_cancelled": 1}},
            "Protected facility audit receipt differs")
        count = fixture.row("""SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS forced
            FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' AND relname<>'schema_migrations'""")
        require(count == {"n": 23, "forced": True}, "Application relations or forced RLS changed")
        if acceptance is not None:
            acceptance(f, fixture)
            return
        db.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '6 minutes',
            mfa_verified_at=clock_timestamp()-interval '5 minutes 1 second' WHERE organization_id=%s AND session_id=%s""", (org, binding[1]))
        call("locations", "list")
        change("locations", "create", 403, name="MFA expired", address="Synthetic", time_zone="UTC")
        print("48.1 passed: HTTPS facility hierarchy, live MFA, scoped privileges, schedules, safe retirement, atomic audit and egress history", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"48.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"48.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"48.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
