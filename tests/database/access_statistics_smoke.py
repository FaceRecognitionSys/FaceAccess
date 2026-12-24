"""Focused Step 56.1 checks on disposable PostgreSQL and protected HTTPS."""

import sys
import traceback

import psycopg

from activation_concurrency import SERVICE_LOGINS, connect, require
from administrator_login_acceptance import audit_failure
from biometric_management_smoke import change, rows
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture

_PATH = "access-statistics/summary"
_SCOPE = dict(from_date="2026-03-08", to_date="2026-03-09", time_zone="America/New_York")
_ACTION = "admin_access_statistics_read"


def counts(granted, denied):
    return dict(total=granted+denied, granted=granted, denied=denied)


def boundary_cases(f, point):
    f.observer.execute("""INSERT INTO faceaccess.access_log
        (organization_id,access_point_id,request_id,occurred_at,location_time_zone,result,
         authentication_method,liveness_result,reason_code,user_anonymized_at)
        VALUES
        (%s,%s,gen_random_uuid(),'2026-03-08 04:59:59.999999+00','UTC','GRANTED','PASSWORD','NOT_APPLICABLE',NULL,NULL),
        (%s,%s,gen_random_uuid(),'2026-03-08 05:00+00','UTC','GRANTED','PASSWORD','NOT_APPLICABLE',NULL,clock_timestamp()),
        (%s,%s,gen_random_uuid(),'2026-03-08 07:00+00','UTC','DENIED','NONE','NOT_APPLICABLE','NO_EFFECTIVE_PERMISSION',NULL),
        (%s,%s,gen_random_uuid(),'2026-03-09 03:59:59.999999+00','UTC','DENIED','FACE','FAILED','NO_EFFECTIVE_PERMISSION',NULL),
        (%s,%s,gen_random_uuid(),'2026-03-09 04:00+00','UTC','GRANTED','PASSWORD','NOT_APPLICABLE',NULL,NULL)""",
        (f.org, point) * 5)
    page = f.call(_PATH, **_SCOPE, breakdown="authentication_method")
    require(page == {
        "scope": dict(_SCOPE, access_point_id=None, authentication_method=None, breakdown="authentication_method"),
        "totals": counts(1, 2), "daily": [dict(date="2026-03-08", **counts(1, 2))],
        "breakdown": {"kind": "authentication_method", "items": [
            dict(authentication_method=method, **counts(granted, denied))
            for method, granted, denied in (("FACE", 0, 1), ("PASSWORD", 1, 0), ("MANUAL", 0, 0), ("NONE", 0, 1))
        ]},
    }, "Local boundaries, method order or anonymized counts differed")
    exact = f.call(_PATH, **_SCOPE, access_point_id=point, authentication_method="PASSWORD")
    require(exact["totals"] == counts(1, 0) and exact["breakdown"] is None, "Exact point and method filter differed")
    empty = f.call(_PATH, from_date="2011-12-29", to_date="2012-01-01", time_zone="Pacific/Apia",
                   breakdown="access_point")
    require(empty["totals"] == counts(0, 0) and empty["daily"] == [
        dict(date=day, **counts(0, 0)) for day in ("2011-12-29", "2011-12-30", "2011-12-31")
    ] and empty["breakdown"] == dict(kind="access_point", items=[], other=counts(0, 0)),
        "Empty reporting window, including the skipped civil date, was not zero-filled")


def point_cases(f, zone):
    points = rows(f, """INSERT INTO faceaccess.access_point(organization_id,zone_id,name,type,updated_at)
        SELECT %s,%s,'Analytics point '||n,'GATE',clock_timestamp()
        FROM generate_series(1,22) n RETURNING access_point_id""", f.org, zone)
    point_ids = sorted(row["access_point_id"] for row in points)
    f.observer.execute("""INSERT INTO faceaccess.access_log
        (organization_id,access_point_id,request_id,occurred_at,location_time_zone,result,authentication_method,liveness_result)
        SELECT %s,id,gen_random_uuid(),'2026-03-10 12:00+00','UTC','GRANTED','PASSWORD','NOT_APPLICABLE'
        FROM unnest(%s::bigint[]) id""", (f.org, point_ids))
    page = f.call(_PATH, from_date="2026-03-10", to_date="2026-03-11", breakdown="access_point")
    require(page["totals"] == counts(22, 0) and page["breakdown"] == {
        "kind": "access_point", "items": [dict(access_point_id=point, **counts(1, 0)) for point in point_ids[:20]],
        "other": counts(2, 0),
    }, "Tied points did not reconcile in deterministic top-20 order")


def run(port, admin, *, acceptance=None):
    with api_fixture(port, admin, facilities=True, history=True, statistics=True) as f:
        site = change(f, "facilities/locations/create", 201, name="Statistics site", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Zone", description=None)["zone_id"]
        point = change(f, "facilities/access-points/create", 201, zone_id=zone, name="Point", type="GATE")["access_point_id"]
        f.call(_PATH, 403, bearer=None, **_SCOPE)
        f.call(_PATH, 403, organization=f.foreign.organization_id, **_SCOPE)
        for invalid in (dict(from_date=20260308), dict(to_date="2026-04-09"),
                        dict(time_zone="EST"), dict(access_point_id=True), dict(breakdown="both"),
                        dict(user_id=f.subject.user_id)):
            f.call(_PATH, 422, **(_SCOPE | invalid))
        boundary_cases(f, point)
        point_cases(f, zone)
        foreign_point = rows(f, """WITH site AS (
            INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
            VALUES (%s,'Foreign site','Synthetic','UTC',clock_timestamp()) RETURNING organization_id,location_id
        ), zone AS (
            INSERT INTO faceaccess.zone(organization_id,location_id,name,updated_at)
            SELECT organization_id,location_id,'Foreign zone',clock_timestamp() FROM site
            RETURNING organization_id,zone_id
        )
        INSERT INTO faceaccess.access_point(organization_id,zone_id,name,type,updated_at)
        SELECT organization_id,zone_id,'Foreign point','GATE',clock_timestamp() FROM zone RETURNING access_point_id""",
                             f.foreign.organization_id)[0]["access_point_id"]
        f.observer.execute("""INSERT INTO faceaccess.access_log
            (organization_id,access_point_id,request_id,occurred_at,location_time_zone,result,authentication_method,liveness_result)
            VALUES (%s,%s,gen_random_uuid(),'2026-03-08 12:00+00','UTC','GRANTED','PASSWORD','NOT_APPLICABLE')""",
            (f.foreign.organization_id, foreign_point))
        require(f.call(_PATH, **_SCOPE, access_point_id=foreign_point)["totals"] == counts(0, 0),
                "The time window included a foreign access point")
        require(len(f.call(_PATH, from_date="2026-03-01", to_date="2026-04-01")["daily"]) == 31,
                "Exact 31-day window did not produce 31 buckets")
        f.call("access-history/list", from_at="2026-03-08T05:00:00Z", to_at="2026-03-09T04:00:00Z")
        receipts = """SELECT count(*) AS n,bool_and(metadata='{}' AND ip_address IS NULL AND target_id IS NULL
            AND request_id IS NOT NULL AND actor_user_id=%s AND target_type='access_log' AND outcome='SUCCESS') AS safe
            FROM faceaccess.audit_log WHERE organization_id=%s AND action=%s"""
        before = rows(f, receipts, f.subject.user_id, f.org, _ACTION)
        require(before == [{"n": 6, "safe": True}], "Successful statistics did not append minimal protected receipts")
        with audit_failure(f.observer, _ACTION):
            f.call(_PATH, 503, **_SCOPE)
        require(rows(f, receipts, f.subject.user_id, f.org, _ACTION) == before, "Audit failure left a success receipt")
        f.call(_PATH, **_SCOPE)

        permission_denied(port, "history_reader", "SELECT user_id FROM faceaccess.access_log")
        permission_denied(port, "history_reader", "SET ROLE faceaccess_access_statistics_owner")
        with connect(port, SERVICE_LOGINS["history_reader"], "statistics561_acl") as conn:
            grants = conn.execute("""SELECT proname FROM pg_proc WHERE pronamespace='faceaccess_api'::regnamespace
                AND has_function_privilege(current_user,oid,'EXECUTE') ORDER BY proname""").fetchall()
            require(grants == [{"proname": name} for name in
                               ("admin_access_history", "admin_access_statistics", "admin_audit_history")],
                    "History worker gained unrelated routines")
        if acceptance is None:
            f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=statement_timestamp()-interval '5 minutes',
                mfa_verified_at=statement_timestamp()-interval '5 minutes' WHERE organization_id=%s AND user_id=%s""",
                (f.org, f.subject.user_id))
            f.call(_PATH, 403, **_SCOPE)
            f.history_channel.close()
            f.call(_PATH, 503, **_SCOPE)
        else:
            acceptance(f, port, admin, point, lambda: rows(f, receipts, f.subject.user_id, f.org, _ACTION))
        require(rows(f, """SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS rls
            FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r'
            AND relname<>'schema_migrations'""") == [{"n": 23, "rls": True}], "Application table or RLS baseline changed")
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.gate_command") == [{"n": 0}], "Statistics created a gate command")

    with api_fixture(port, admin, statistics=True, omit_capability="view_access_logs") as f:
        f.call(_PATH, 403, **_SCOPE)
    print("56.1 passed: protected HTTPS, local dates, totals and breakdowns, tenant and capability denial, "
          "MFA, restricted grants, receipt rollback and Step 55 compatibility", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"56.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"56.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"56.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
