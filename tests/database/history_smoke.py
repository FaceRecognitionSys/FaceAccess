"""Focused Step 55.1 verification on disposable PostgreSQL and protected HTTPS."""

import json
import sys
import traceback
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import psycopg

from activation_concurrency import SERVICE_LOGINS, connect, require
from administrator_login_acceptance import audit_failure
from biometric_management_smoke import change, rows
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture


def window():
    now = datetime.now(timezone.utc)
    return dict(from_at=(now-timedelta(hours=1)).isoformat(), to_at=(now+timedelta(hours=1)).isoformat())


def run(port, admin, *, acceptance=None):
    scope = window()
    with api_fixture(port, admin, facilities=True, history=True) as f:
        access, audit = "access-history/list", "audit-history/list"
        site = change(f, "facilities/locations/create", 201, name="History fixture", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Zone", description=None)
        point = change(f, "facilities/access-points/create", 201, zone_id=zone["zone_id"],
                       name="Point", type="GATE")["access_point_id"]
        for instant, amount in ((scope["from_at"], 51), (scope["to_at"], 1)):
            f.observer.execute("""INSERT INTO faceaccess.access_log(organization_id,access_point_id,request_id,
                occurred_at,location_time_zone,result,authentication_method,liveness_result,reason_code,user_anonymized_at)
                SELECT %s,%s,gen_random_uuid(),%s,'UTC','DENIED','PASSWORD','NOT_APPLICABLE','NO_EFFECTIVE_PERMISSION',
                    clock_timestamp() FROM generate_series(1,%s)""", (f.org, point, instant, amount))
        f.observer.execute("""INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,outcome,metadata)
            VALUES (%s,'SYSTEM','admin_user_create','app_user','SUCCESS','{"private":"synthetic-hidden-field"}'),
                   (%s,'SYSTEM','term53_result','app_user','SUCCESS','{}')""", (f.org, f.org))

        f.call(access, 403, bearer=None, **scope)
        f.call(access, 403, organization=f.foreign.organization_id, **scope)
        f.call(access, 422, **scope, limit=20)
        f.call(access, 422, **scope, user_id=True)
        f.call(access, 422, from_at=scope["from_at"], to_at="2099-01-01T00:00:00Z")
        f.call(audit, 422, **scope, action="term53_result")
        first = f.call(access, **scope, result="DENIED", access_point_id=point)
        second = f.call(access, **scope, result="DENIED", access_point_id=point, cursor=first["next_cursor"])
        items = first["items"] + second["items"]
        ids = [item["access_log_id"] for item in items]
        require(len(first["items"]) == 50 and len(second["items"]) == 1 and second["next_cursor"] is None
                and ids == sorted(set(ids), reverse=True), "Equal-timestamp cursor did not traverse the half-open window")
        require(all(item["anonymized"] and item["user_id"] is None for item in items), "Anonymized history changed")
        report = f.call(audit, **scope, action="admin_user_create")
        require(len(report["items"]) == 1 and set(report["items"][0]) == {
            "audit_log_id", "occurred_at", "actor_type", "actor_user_id", "action", "target_type", "outcome"
        } and "synthetic-hidden-field" not in json.dumps(report), "Audit response disclosed internal fields")

        def receipts():
            return rows(f, """SELECT action,count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s
                AND action IN ('admin_access_history_read','admin_audit_history_read')
                AND metadata='{}' GROUP BY action ORDER BY action""", f.org)

        baseline = [{"action": "admin_access_history_read", "n": 2}, {"action": "admin_audit_history_read", "n": 1}]
        require(receipts() == baseline, "Successful reads did not produce one protected receipt each")
        with audit_failure(f.observer, "admin_audit_history_read"):
            f.call(audit, 503, **scope)
        require(receipts() == baseline, "Audit failure left a successful receipt")
        f.call(audit, **scope)

        for query in ("SELECT metadata FROM faceaccess.audit_log", "SELECT * FROM faceaccess.access_log",
                      "SET ROLE faceaccess_history_reader_owner", "SELECT faceaccess.set_tenant_context(1)"):
            permission_denied(port, "history_reader", query)
        with connect(port, SERVICE_LOGINS["history_reader"], "history551_acl") as conn:
            grants = conn.execute("""SELECT proname FROM pg_proc WHERE pronamespace='faceaccess_api'::regnamespace
                AND has_function_privilege(current_user,oid,'EXECUTE') ORDER BY proname""").fetchall()
            require(grants == [{"proname": "admin_access_history"}, {"proname": "admin_audit_history"}],
                    "History worker gained unrelated routines")
        if acceptance is None:
            f.observer.execute("""UPDATE faceaccess.auth_session
                SET created_at=statement_timestamp()-interval '5 minutes',mfa_verified_at=statement_timestamp()-interval '5 minutes'
                WHERE organization_id=%s AND user_id=%s""", (f.org, f.subject.user_id))
            f.call(access, 403, **scope)
            f.call(audit, 403, **scope)
            f.history_channel.close()
            f.call(access, 503, **scope)
        else:
            acceptance(f, port, admin, scope, point, first["next_cursor"], receipts)

        require(rows(f, """SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS rls
            FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r'
            AND relname<>'schema_migrations'""") == [{"n": 23, "rls": True}], "Application table or RLS baseline changed")
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.gate_command") == [{"n": 0}], "History reads created commands")

    for capability, allowed, denied in (("view_audit_logs", access, audit), ("view_access_logs", audit, access)):
        with api_fixture(port, admin, history=True, omit_capability=capability) as f:
            f.call(allowed, **scope)
            f.call(denied, 403, **scope)
    print("55.1 passed: HTTPS, independent capabilities, live MFA, half-open filters, stable pages, restricted grants, "
          "redaction, atomic read receipts and fail-closed worker loss", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"55.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"55.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"55.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
