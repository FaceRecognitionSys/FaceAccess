"""Consolidated Step 55.2 acceptance on disposable PostgreSQL and protected HTTPS."""

import json
import sys
import traceback
from datetime import datetime, timedelta
from functools import partial
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

import jwt
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_acceptance import Fixture
from administrator_login_smoke import post, start_worker
from backend.activation_crypto import new_token
from backend.activation_runtime import HISTORY_RESPONSE_LIMIT, PrivateClient
from backend.administrator_auth import create_administrator_app
from biometric_management_smoke import rows
from history_smoke import run
from role_administration_smoke import permission_denied
from subscription_management_api_acceptance import wait_for_clock

_ACCESS = "access-history/list"
_AUDIT = "audit-history/list"


def gateway(f, history):
    app = partial(create_administrator_app, **(f.clients | {"history": history}))
    origin, context = f.stack.enter_context(tls_server(app, f.root))
    return partial(post, origin, context)


def route_contract(f, scope, point, cursor):
    foreign = f.foreign.organization_id
    marker = "synthetic-history-" + new_token()
    proof_id = uuid4()
    foreign_cursor = rows(f, """INSERT INTO faceaccess.audit_log
        (organization_id,actor_type,action,target_type,target_id,outcome,request_id,ip_address,metadata)
        VALUES (%s,'SYSTEM','admin_user_create','app_user',999999,'FAILURE',%s,'192.0.2.44',%s),
               (%s,'SYSTEM','admin_user_create','app_user',999999,'DENIED',%s,'192.0.2.44',%s)
        RETURNING occurred_at,audit_log_id AS record_id""",
        foreign, uuid4(), Jsonb({"private": marker}), f.org, proof_id, Jsonb({"private": marker}))[0]
    foreign_cursor["occurred_at"] = foreign_cursor["occurred_at"].isoformat()
    f.call(_AUDIT, 422, **scope, cursor=cursor)
    for path in (_ACCESS, _AUDIT):
        if path == _AUDIT:
            cursor = {k:v for k,v in cursor.items() if k != "binding"}
        f.call(path, 403, organization=foreign, **scope, cursor=cursor)
        f.call(path, 422, **scope, cursor={**cursor, "record_id": True})
        f.call(path, 422, **scope, cursor={**cursor, "occurred_at": scope["to_at"]})
        f.call(path, 422, **scope, cursor={**cursor, "organization": foreign})
    empty = f.call(_AUDIT, **scope, cursor=foreign_cursor, actor_type="SYSTEM",
                   action="admin_user_create", outcome="FAILURE")
    require(empty == {"items": [], "next_cursor": None}, "Foreign audit row appeared under local filtering")
    result = f.call(_AUDIT, **scope, actor_type="SYSTEM", action="admin_user_create", outcome="DENIED")
    require(len(result["items"]) == 1 and result["items"][0]["actor_user_id"] is None, "Unknown audit actor was reconstructed")
    absent((marker, str(proof_id), "192.0.2.44"), json.dumps(result))
    require(not f.call(_AUDIT, **scope, actor_user_id=f.subject.user_id,
                       action="admin_user_create", outcome="DENIED")["items"], "Actor filter returned an unknown actor")

    instant = datetime.fromisoformat(scope["from_at"]) + timedelta(microseconds=1)
    f.observer.execute("""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,
        occurred_at,location_time_zone,result,authentication_method,liveness_result,reason_code)
        VALUES (%s,NULL,%s,%s,%s,'UTC','DENIED','NONE','NOT_APPLICABLE',%s),
               (%s,%s,%s,%s,%s,'UTC','GRANTED','PASSWORD','NOT_APPLICABLE',NULL)""",
        (f.org, point, uuid4(), instant, marker, f.org, f.subject.user_id, point, uuid4(), instant))
    unknown = f.call(_ACCESS, **scope, access_point_id=point, result="DENIED", authentication_method="NONE")["items"]
    require(len(unknown) == 1 and unknown[0]["user_id"] is None and not unknown[0]["anonymized"]
            and unknown[0]["reason_code"] is None, "Unknown subject or private denial reason projected incorrectly")
    absent((marker,), json.dumps(unknown))
    known = f.call(_ACCESS, **scope, user_id=f.subject.user_id, result="GRANTED", authentication_method="PASSWORD")
    require(len(known["items"]) == 1 and known["items"][0]["user_id"] == f.subject.user_id
            and known["items"][0]["result"] == "GRANTED", "Exact access filters selected the wrong row")

    to_at = (datetime.fromisoformat(scope["from_at"]) + timedelta(days=31)).isoformat()
    f.call(_ACCESS, from_at=scope["from_at"], to_at=to_at)
    f.call(_AUDIT, 422, from_at=scope["from_at"],
           to_at=(datetime.fromisoformat(to_at) + timedelta(microseconds=1)).isoformat())
    for timestamp, amount in ((scope["from_at"], 51), (scope["to_at"], 1)):
        f.observer.execute("""INSERT INTO faceaccess.audit_log
            (organization_id,actor_type,action,target_type,outcome,occurred_at)
            SELECT %s,'SYSTEM','admin_facility_update','location','FAILURE',%s FROM generate_series(1,%s)""",
            (f.org, timestamp, amount))
    filters = dict(scope, action="admin_facility_update", outcome="FAILURE")
    first = f.call(_AUDIT, **filters)
    second = f.call(_AUDIT, **filters, cursor=first["next_cursor"])
    ids = [item["audit_log_id"] for item in first["items"] + second["items"]]
    require(len(first["items"]) == 50 and len(second["items"]) == 1 and second["next_cursor"] is None
            and ids == sorted(set(ids), reverse=True), "Audit cursor skipped or duplicated equal-timestamp rows")
    oversized = Request(f.origin + "/admin/" + _ACCESS, b" " * 4097, {
        "Content-Type": "application/json", "Origin": f.origin, "X-FaceAccess-Activation": "1",
        "Authorization": "Bearer " + f.token,
    })
    try:
        with urlopen(oversized, context=f.context, timeout=8):
            raise AssertionError("Oversized history request was accepted")
    except HTTPError as response:
        with response:
            require(response.code == 413 and json.load(response) == {"status": "denied"}, "Oversized body leaked details")

    class MalformedHistory:
        def call(self, operation, **fields):
            page = known if operation == "access" else result
            return {"items": [dict(page["items"][0], internal=marker)], "next_cursor": None}

    malformed = gateway(f, MalformedHistory())
    for path in (_ACCESS, _AUDIT):
        denial, _ = malformed(path, {"organization": f.org, **scope}, token=f.token, status=503)
        require(denial == {"status": "denied"}, "Malformed worker response bypassed the typed allowlist")
    return marker


def indexed_plans(f, port, admin, point):
    f.observer.execute("""INSERT INTO faceaccess.access_log (organization_id,access_point_id,request_id,
        occurred_at,location_time_zone,result,authentication_method,liveness_result)
        SELECT %s,%s,gen_random_uuid(),statement_timestamp()-n*interval '15 minutes','UTC','GRANTED','PASSWORD','NOT_APPLICABLE'
        FROM generate_series(1,10000) n""", (f.org, point))
    f.observer.execute("""INSERT INTO faceaccess.audit_log (organization_id,actor_type,action,target_type,outcome,occurred_at)
        SELECT %s,'SYSTEM','admin_user_create','app_user','SUCCESS',statement_timestamp()-n*interval '15 minutes'
        FROM generate_series(1,10000) n""", (f.org,))
    for kind in ("access", "audit"):
        table, index = kind + "_log", kind + "_log_tenant_history_idx"
        f.observer.execute(sql.SQL("ANALYZE faceaccess.{}").format(sql.Identifier(table)))
        with connect(port, admin, "history552_explain") as conn:
            conn.execute("SELECT faceaccess.set_tenant_context(%s)", (f.org,))
            conn.execute("SET LOCAL ROLE faceaccess_history_reader_owner")
            fields = sql.SQL(" AND action='admin_user_create' AND target_type='app_user'") if kind == "audit" else sql.SQL("")
            query = sql.SQL("""EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
                SELECT occurred_at,{key} FROM faceaccess.{table}
                WHERE organization_id=%s AND occurred_at>=statement_timestamp()-interval '10 days'
                AND (occurred_at,{key})<(statement_timestamp()-interval '1 day',1::bigint){fields}
                ORDER BY occurred_at DESC,{key} DESC LIMIT 51""").format(
                    key=sql.Identifier(table+"_id"), table=sql.Identifier(table), fields=fields)
            plan = conn.execute(query, (f.org,)).fetchone()["QUERY PLAN"][0]["Plan"]
            pending, indexes = [plan], set()
            while pending:
                node = pending.pop()
                if "Index Name" in node:
                    indexes.add(node["Index Name"])
                pending.extend(node.get("Plans", []))
            require(plan["Node Type"] == "Limit" and plan["Actual Rows"] == 51
                    and index in indexes,
                    f"{kind} seek plan used {sorted(indexes)} and returned {plan['Actual Rows']} rows")
    print("55.2 plans: access and audit keyset indexes each returned 51 rows below Limit", flush=True)


def live_authority_and_bounds(f, port, scope, receipts, *, path=None, receipt_action="admin_access_history_read"):
    audit_path, access_path = (path, path) if path is not None else (_AUDIT, _ACCESS)
    claims = jwt.decode(f.token, options={"verify_signature": False})
    params = (f.org, int(claims["sid"]))
    original = rows(f, "SELECT created_at,mfa_verified_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s",
                    *params)[0]
    f.call(audit_path, **scope)
    deadline = rows(f, """UPDATE faceaccess.auth_session
        SET created_at=statement_timestamp()-interval '299.25 seconds',
            mfa_verified_at=statement_timestamp()-interval '299.25 seconds'
        WHERE organization_id=%s AND session_id=%s
        RETURNING mfa_verified_at+interval '5 minutes' AS cutoff""", *params)[0]["cutoff"]
    before = receipts()

    def cross_expiry():
        require(rows(f, "SELECT clock_timestamp()<%s AS active", deadline)[0]["active"], "MFA expired before observed wait")
        wait_for_clock(f.observer, deadline)

    Fixture(port, f.observer, None).race(f.org, lambda: f.call(audit_path, 403, **scope),
                                       before_release=cross_expiry, application_pattern="runtime_history_reader_%")
    require(receipts() == before, "MFA expiry during lock wait produced a successful receipt")
    f.call(access_path, 403, **scope)
    f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=%s,mfa_verified_at=%s
        WHERE organization_id=%s AND session_id=%s""", (original["created_at"], original["mfa_verified_at"], *params))
    with f.observer.transaction():
        f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
        f.call(access_path, 503, **scope)
    require(receipts() == before, "Lock timeout wrote a successful read")

    f.observer.execute("""CREATE FUNCTION faceaccess.test_history_pause() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_sleep(3); RETURN NEW; END; $$""")
    f.observer.execute(sql.SQL("""CREATE TRIGGER test_history_pause BEFORE INSERT ON faceaccess.audit_log
        FOR EACH ROW WHEN (NEW.action={}) EXECUTE FUNCTION faceaccess.test_history_pause()""").format(sql.Literal(receipt_action)))
    try:
        f.call(access_path, 503, **scope)
    finally:
        f.observer.execute("DROP TRIGGER test_history_pause ON faceaccess.audit_log")
        f.observer.execute("DROP FUNCTION faceaccess.test_history_pause()")
    require(receipts() == before, "Statement timeout committed a read receipt")
    f.call(access_path, **scope)
    after = receipts()
    f.now[0] += 300
    admit = f.limiter.bind("history_reader", "history-budget-fixture")
    for _ in range(30):
        require(admit("reserve", stage="history_reader", source="127.0.0.1", organization=f.org), "Budget failed to fill")
        admit("release")
    denial, _ = f.request(access_path, {"organization": f.org, **scope}, token=f.token, status=429)
    require(denial == {"status": "denied"} and receipts() == after, "Exhausted admission reached the database")
    print(f"{access_path}: post-lock MFA expiry, lock and statement timeouts, rollback, retry and admission bound", flush=True)


def recovery(f, port, admin, pg_bin, scope, receipts, marker):
    for role, query in (
        ("history_reader", "SELECT secret_hash FROM faceaccess.user_credential"),
        ("history_reader", "SELECT * FROM faceaccess.gate_event"),
        ("history_reader", "DELETE FROM faceaccess.audit_log"),
        ("user_admin", "SELECT faceaccess_api.admin_audit_history(1,1,1,1,now(),now(),NULL,NULL,NULL,NULL,NULL,NULL)"),
    ):
        permission_denied(port, role, query)
    f.call("users/list")
    f.call("roles/list")
    f.call("facilities/locations/list")
    logins = rows(f, """SELECT DISTINCT usename FROM pg_stat_activity WHERE application_name LIKE %s
        OR application_name LIKE %s""", "runtime_history_reader_%", "runtime_user_admin_%")
    require({row["usename"] for row in logins} >= {SERVICE_LOGINS["history_reader"], SERVICE_LOGINS["user_admin"]},
            "History and management workers shared database authority")

    before = receipts()
    f.observer.close()
    change_db(port, admin, pg_bin, f.directory, lambda: f.call(_AUDIT, 503, **scope))
    f.observer = f.stack.enter_context(connect(port, admin, "history552_recovered", autocommit=True))
    require(receipts() == before, "Unavailable database recorded a successful read")
    f.call(_AUDIT, **scope)
    f.history_channel.close()
    f.call(_ACCESS, 503, **scope)
    f.call("users/list")
    channel, _ = start_worker(f.stack, port, "history_reader", f.limiter)
    recovered = gateway(f, PrivateClient(channel, response_limit=HISTORY_RESPONSE_LIMIT))
    recovered(_ACCESS, {"organization": f.org, **scope}, token=f.token, status=200)
    recovered(_AUDIT, {"organization": f.org, **scope}, token=f.token, status=200)
    f.request("logout", {"organization": f.org}, cookie=f.refresh, status=204)
    denied, _ = recovered(_AUDIT, {"organization": f.org, **scope}, token=f.token, status=403)
    require(denied == {"status": "denied"}, "Logged-out session read the history")
    absent((marker, f.phrase, f.phc, f.token, f.refresh),
           (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("55.2 recovery: separated logins, database restart, worker replacement, logout and redaction", flush=True)


def accept(f, port, admin, scope, point, cursor, receipts, pg_bin):
    marker = route_contract(f, scope, point, cursor)
    indexed_plans(f, port, admin, point)
    audit_high_water = rows(f, "SELECT max(audit_log_id) AS id FROM faceaccess.audit_log WHERE organization_id=%s",
                           f.org)[0]["id"]

    def history():
        return rows(f, """SELECT
            (SELECT md5(string_agg(to_jsonb(x)::text,E'\\n' ORDER BY access_log_id))
             FROM faceaccess.access_log x WHERE organization_id=%s) AS access,
            (SELECT md5(string_agg(to_jsonb(x)::text,E'\\n' ORDER BY audit_log_id))
             FROM faceaccess.audit_log x WHERE organization_id=%s AND audit_log_id<=%s) AS audit""",
            f.org, f.org, audit_high_water)
    before = history()
    live_authority_and_bounds(f, port, scope, receipts)
    recovery(f, port, admin, pg_bin, scope, receipts, marker)
    require(history() == before, "History reads or recovery modified original records")
    print("55.2 passed: both HTTPS contracts, exact filters, historical preservation and consolidated recovery", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], acceptance=partial(accept, pg_bin=sys.argv[3]))
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"55.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"55.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"55.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
