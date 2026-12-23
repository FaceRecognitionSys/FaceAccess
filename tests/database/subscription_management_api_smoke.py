"""Focused Step 49.1 checks through the existing isolated HTTPS fixture."""

import sys
import traceback
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
import psycopg

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from administrator_login_acceptance import audit_failure
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture


def run(port, admin, *, acceptance=None):
    with api_fixture(port, admin, facilities=True, subscriptions=True) as f:
        org, db = f.org, f.observer
        claims = jwt.decode(f.token, options={"verify_signature": False})
        binding = (org, int(claims["sid"]), f.subject.user_id, claims["exp"])
        call = f.call

        def change(path, status=200, **fields):
            return call(path, status, request_id=str(uuid4()), **fields)

        for role, query in (
            ("subscription_admin", "SELECT * FROM faceaccess.access_plan"),
            ("subscription_admin", "SELECT secret_hash FROM faceaccess.user_credential"),
            ("subscription_admin", "SET ROLE faceaccess_subscription_admin_owner"),
            ("subscription_admin", "SELECT faceaccess.set_tenant_context(1)"),
            ("facility_admin", "SELECT faceaccess_api.admin_entitlement_read(1,1,1,1,'access_plan',NULL,0,NULL,NULL,NULL,NULL,NULL)"),
        ):
            permission_denied(port, role, query)
        call("roles/list")
        call("facilities/locations/list")
        call("access-plans/list", 403, bearer=None)
        call("access-plans/list", 403, organization=f.foreign.organization_id)
        user = change("users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic", last_name="Plan", username="plan-fixture")
        uid = user["user_id"]
        fields = {"name": "  Plan%Fixed ", "description": "Synthetic", "duration_days": 2, "price": "19.90", "currency_code": "USD"}
        change("access-plans/create", 422, **dict(fields, price=19.90))
        change("access-plans/create", 422, **dict(fields, price="19.999"))
        change("access-plans/create", 422, **dict(fields, currency_code="usd"))
        change("access-plans/create", 422, **dict(fields, currency_code=None))
        with connect(port, SERVICE_LOGINS["subscription_admin"], "491_sql_validation") as conn:
            denied = api(conn, "admin_access_plan_change", (*binding, "create", uuid4(), None, None,
                         "SQL fixture", None, 1, "10.001", "USD"))["admin_access_plan_change"]
            require(denied is None, "SQL rounded an invalid price")
        plan = change("access-plans/create", 201, **fields)
        pid = plan["plan_id"]
        require(plan["price"] == "19.90" and plan["currency_code"] == "USD" and plan["name"] == "Plan%Fixed"
                and call("access-plans/get", plan_id=pid) == plan
                and call("access-plans/list", prefix="PLAN%") == {"items": [plan], "next_after": None}, "Plan projection or literal search failed")
        foreign = db.execute("""INSERT INTO faceaccess.access_plan(organization_id,name,updated_at)
            VALUES(%s,'Foreign',clock_timestamp()) RETURNING plan_id""", (f.foreign.organization_id,)).fetchone()["plan_id"]
        change("subscriptions/create", 403, user_id=uid, plan_id=foreign)
        call("access-plans/get", 403, plan_id=foreign)
        start = (datetime.now(timezone.utc) + timedelta(days=1)).astimezone(timezone(timedelta(hours=-5)))
        future = start.isoformat()
        change("subscriptions/create", 403, user_id=uid, plan_id=pid, start_at=future,
               end_at=(start + timedelta(days=1)).isoformat())
        change("subscriptions/create", 403, user_id=uid, plan_id=pid, start_at="2000-01-01T00:00:00Z")
        term = change("subscriptions/create", 201, user_id=uid, plan_id=pid, start_at=future)
        first_id = term["user_access_plan_id"]
        require(term["derived_state"] == "SCHEDULED" and term["assigned_by"] == f.subject.user_id
                and datetime.fromisoformat(term["end_at"]) - datetime.fromisoformat(term["start_at"]) == timedelta(days=2),
                "Fixed period or assigning actor incorrect")
        change("subscriptions/create", 403, user_id=uid, plan_id=pid, start_at=future)
        change("access-plans/retire", 403, plan_id=pid, expected_updated_at=plan["updated_at"])
        edited = change("access-plans/update", plan_id=pid, expected_updated_at=plan["updated_at"],
                        **dict(fields, duration_days=3, price="20.00"))
        require(edited["price"] == "20.00" and call("subscriptions/get", user_access_plan_id=first_id) == term,
                "Plan edit rewrote an assigned term")
        change("access-plans/update", 403, plan_id=pid, expected_updated_at=plan["updated_at"], **dict(fields, duration_days=4))
        renewed = change("subscriptions/renew", 201, user_access_plan_id=first_id, expected_updated_at=term["updated_at"])
        next_id = renewed["user_access_plan_id"]
        require(renewed["start_at"] == term["end_at"]
                and datetime.fromisoformat(renewed["end_at"]) - datetime.fromisoformat(renewed["start_at"]) == timedelta(days=3),
                "Finite renewal failed to append an adjacent term")
        change("subscriptions/renew", 403, user_access_plan_id=first_id, expected_updated_at=term["updated_at"])
        suspended = change("subscriptions/suspend", user_access_plan_id=next_id, expected_updated_at=renewed["updated_at"])
        require(suspended["derived_state"] == "SUSPENDED"
                and call("subscriptions/list", plan_id=pid, user_id=uid, derived_state="SUSPENDED")["items"] == [suspended],
                "Suspension or term filter failed")
        change("subscriptions/create", 403, user_id=uid, plan_id=pid, start_at=renewed["start_at"])
        revoked = change("subscriptions/revoke", user_access_plan_id=next_id, expected_updated_at=suspended["updated_at"])
        require(revoked["derived_state"] == "REVOKED", "Revocation failed")
        successor = change("subscriptions/create", 201, user_id=uid, plan_id=pid, start_at=renewed["start_at"])
        change("subscriptions/revoke", user_access_plan_id=successor["user_access_plan_id"], expected_updated_at=successor["updated_at"])
        change("subscriptions/revoke", user_access_plan_id=first_id, expected_updated_at=term["updated_at"])
        retired = change("access-plans/retire", plan_id=pid, expected_updated_at=edited["updated_at"])
        require(not retired["is_active"] and retired["retired_at"] and call("access-plans/get", plan_id=pid) == retired
                and len(call("subscriptions/list", plan_id=pid)["items"]) == 3, "Retirement discarded plan or term history")
        change("subscriptions/create", 403, user_id=uid, plan_id=pid, start_at=future)

        open_plan = change("access-plans/create", 201, name="Open term", description=None, duration_days=None, price=None, currency_code=None)
        open_pid = open_plan["plan_id"]
        predecessor = change("subscriptions/create", 201, user_id=uid, plan_id=open_pid)
        require(predecessor["end_at"] is None and predecessor["derived_state"] == "CURRENT", "Indefinite assignment failed")
        old_id = predecessor["user_access_plan_id"]
        change("subscriptions/renew", 403, user_access_plan_id=old_id, expected_updated_at=predecessor["updated_at"])
        request = str(uuid4())
        convert = {"request_id": request, "user_access_plan_id": old_id, "expected_updated_at": predecessor["updated_at"],
                   "end_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(), "close_open_term": True}
        with audit_failure(db, "admin_entitlement_term_renew"):
            call("subscriptions/renew", 503, **convert)
        require(call("subscriptions/get", user_access_plan_id=old_id) == predecessor
                and call("subscriptions/list", plan_id=open_pid)["items"] == [predecessor], "Late audit failure left partial renewal")
        converted = call("subscriptions/renew", 201, **convert)
        require(call("subscriptions/get", user_access_plan_id=old_id)["end_at"] == converted["start_at"], "Indefinite term did not close at the boundary")
        call("subscriptions/renew", 403, **convert)
        audit = db.execute("""SELECT actor_user_id,target_id,metadata FROM faceaccess.audit_log
            WHERE organization_id=%s AND request_id=%s AND outcome='SUCCESS'""", (org, request)).fetchone()
        require(audit == {"actor_user_id": f.subject.user_id, "target_id": converted["user_access_plan_id"],
                         "metadata": {"status": "ACTIVE", "previous_status": "ACTIVE", "predecessor_id": old_id, "closed_open_term": True}},
                "Renewal audit did not bind predecessor and successor")
        expired = db.execute("""INSERT INTO faceaccess.user_access_plan(organization_id,user_id,plan_id,start_at,end_at,updated_at)
            VALUES(%s,%s,%s,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day',clock_timestamp())
            RETURNING user_access_plan_id""", (org, uid, open_pid)).fetchone()["user_access_plan_id"]
        expired_view = call("subscriptions/get", user_access_plan_id=expired)
        expired_items = call("subscriptions/list", plan_id=open_pid, derived_state="EXPIRED")["items"]
        require(expired_view["status"] == "ACTIVE" and expired_view["derived_state"] == "EXPIRED"
                and [item["user_access_plan_id"] for item in expired_items] == [old_id, expired],
                "Expiry required a status rewrite or returned incorrect history")
        tables = db.execute("""SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS forced FROM pg_class
            WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' AND relname<>'schema_migrations'""").fetchone()
        require(tables == {"n": 23, "forced": True}, "Application relations or forced RLS changed")
        if acceptance is not None:
            acceptance(f, binding, uid)
            return
        db.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '6 minutes',
            mfa_verified_at=clock_timestamp()-interval '5 minutes 1 second' WHERE organization_id=%s AND session_id=%s""",
            (org, binding[1]))
        call("access-plans/list")
        change("subscriptions/create", 403, user_id=uid, plan_id=open_pid)
        change("access-plans/create", 403, **dict(fields, name="Too late"))
        print("49.1 passed: protected HTTPS plans, assignments and term lifecycle, exact prices, expiry, tenant isolation, MFA and atomic audit", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"49.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"49.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"49.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
