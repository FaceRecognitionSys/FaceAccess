"""Consolidated Step 56.2 access-statistics acceptance on disposable PostgreSQL."""

import json
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import psycopg

from access_statistics_smoke import _ACTION, _PATH, _SCOPE, counts, run
from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_smoke import post, start_worker
from backend.activation_crypto import new_token
from backend.activation_runtime import HISTORY_RESPONSE_LIMIT, PrivateClient
from backend.administrator_auth import create_administrator_app
from biometric_management_smoke import rows
from history_acceptance import live_authority_and_bounds
from role_administration_smoke import permission_denied


def gateway(f, statistics):
    app = partial(create_administrator_app, **(f.clients | {"access_statistics": statistics}))
    origin, context = f.stack.enter_context(tls_server(app, f.root))
    return partial(post, origin, context)


def calendar_and_contracts(f, point):
    marker = "synthetic-statistics-" + new_token()
    f.observer.execute("""INSERT INTO faceaccess.access_log
        (organization_id,access_point_id,request_id,occurred_at,location_time_zone,result,
         authentication_method,liveness_result,reason_code,user_anonymized_at)
        VALUES (%s,%s,gen_random_uuid(),'2026-11-01 05:30+00','UTC','GRANTED','PASSWORD','NOT_APPLICABLE',NULL,clock_timestamp()),
               (%s,%s,gen_random_uuid(),'2026-11-01 06:30+00','UTC','DENIED','FACE','FAILED',%s,NULL),
               (%s,%s,gen_random_uuid(),'2011-12-30 09:59:59.999999+00','UTC','GRANTED','MANUAL','NOT_APPLICABLE',NULL,NULL),
               (%s,%s,gen_random_uuid(),'2011-12-30 10:00+00','UTC','DENIED','NONE','NOT_APPLICABLE','NO_EFFECTIVE_PERMISSION',NULL)""",
        (f.org, point, f.org, point, marker, f.org, point, f.org, point))
    fall = dict(from_date="2026-11-01", to_date="2026-11-03", time_zone="America/New_York", access_point_id=point)
    page = f.call(_PATH, **fall, breakdown="access_point")
    require(page["totals"] == counts(1, 1) and page["daily"] == [
        dict(date="2026-11-01", **counts(1, 1)), dict(date="2026-11-02", **counts(0, 0))
    ] and page["breakdown"] == {"kind": "access_point",
        "items": [dict(access_point_id=point, **counts(1, 1))], "other": counts(0, 0)},
        "Repeated local hours or aggregate reconciliation differed")
    skipped = f.call(_PATH, from_date="2011-12-29", to_date="2012-01-01", time_zone="Pacific/Apia",
                     breakdown="authentication_method")
    require(skipped["totals"] == counts(1, 1) and skipped["daily"] == [
        dict(date="2011-12-29", **counts(1, 0)), dict(date="2011-12-30", **counts(0, 0)),
        dict(date="2011-12-31", **counts(0, 1))
    ] and skipped["breakdown"]["items"] == [
        dict(authentication_method=method, **counts(granted, denied))
        for method, granted, denied in (("FACE", 0, 0), ("PASSWORD", 0, 0), ("MANUAL", 1, 0), ("NONE", 0, 1))
    ], "A populated date-line transition was not grouped or zero-filled correctly")
    tied = rows(f, """WITH points AS (
            SELECT access_point_id,row_number() OVER (ORDER BY access_point_id) AS rank
            FROM faceaccess.access_log
            WHERE organization_id=%s AND occurred_at=timestamptz '2026-03-10 12:00+00'
        )
        INSERT INTO faceaccess.access_log (organization_id,access_point_id,request_id,occurred_at,
            location_time_zone,result,authentication_method,liveness_result,reason_code)
        SELECT %s,access_point_id,gen_random_uuid(),'2026-03-11 12:00+00','UTC',
            CASE WHEN rank<=20 THEN 'GRANTED' ELSE 'DENIED' END,'PASSWORD','NOT_APPLICABLE',
            CASE WHEN rank>20 THEN 'NO_EFFECTIVE_PERMISSION' END FROM points RETURNING access_point_id""",
                f.org, f.org)
    ids = sorted(row["access_point_id"] for row in tied)
    points_page = f.call(_PATH, from_date="2026-03-11", to_date="2026-03-12", breakdown="access_point")
    require(points_page["totals"] == counts(20, 2) and points_page["breakdown"] == {
        "kind": "access_point", "items": [dict(access_point_id=key, **counts(1, 0)) for key in ids[:20]],
        "other": counts(0, 2),
    }, "Tied groups lost the denied decisions in the remainder")
    absent((marker,), json.dumps(page))
    for invalid in ({"from_date": "2026-11-01T00:00:00Z"}, {"from_date": "2026-02-30"},
                    {"to_date": "2026-11-01"}, {"authentication_method": "password"},
                    {"time_zone": "right/UTC"}, {"access_point_id": 2**63}):
        f.call(_PATH, 422, **(fall | invalid))
    oversized = Request(f.origin + "/admin/" + _PATH, b" " * 4097, {
        "Content-Type": "application/json", "Origin": f.origin, "X-FaceAccess-Activation": "1",
        "Authorization": "Bearer " + f.token,
    })
    try:
        with urlopen(oversized, context=f.context, timeout=8):
            raise AssertionError("Oversized statistics request was accepted")
    except HTTPError as response:
        with response:
            require(response.code == 413 and json.load(response) == {"status": "denied"}, "Oversized body leaked details")

    class MalformedStatistics:
        def call(self, operation, **fields):
            bad_counts = page["totals"] | {"total": 99} if fields["breakdown"] == "none" else page["totals"] | {"secret": marker}
            return page | {"totals": bad_counts}

    request = gateway(f, MalformedStatistics())
    for breakdown in ("none", "access_point"):
        denied, _ = request(_PATH, {"organization": f.org, **fall, "breakdown": breakdown}, token=f.token, status=503)
        require(denied == {"status": "denied"}, "Malformed statistics response bypassed the typed contract")
    return marker


def one_snapshot(f, point):
    scope = dict(_SCOPE, access_point_id=point, breakdown="authentication_method")
    before = f.call(_PATH, **scope)
    # Pause the receipt after the aggregate statement. A concurrent commit is visible only on the next call.
    barrier = -562
    f.observer.execute("""CREATE FUNCTION faceaccess.test_statistics_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_advisory_xact_lock(-562::bigint); RETURN NEW; END; $$""")
    f.observer.execute("""CREATE TRIGGER test_statistics_snapshot BEFORE INSERT ON faceaccess.audit_log
        FOR EACH ROW WHEN (NEW.action='admin_access_statistics_read')
        EXECUTE FUNCTION faceaccess.test_statistics_snapshot()""")
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            with f.observer.transaction():
                f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (barrier,))
                future = executor.submit(f.call, _PATH, **scope)
                deadline = time.monotonic()+0.85
                while not rows(f, """SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name LIKE %s
                    AND wait_event='advisory' AND pg_backend_pid()=ANY(pg_blocking_pids(pid))) AS blocked""",
                               "runtime_history_reader_%")[0]["blocked"]:
                    require(time.monotonic() < deadline, "Could not observe the statistics receipt waiting")
                    f.observer.execute("SELECT pg_stat_clear_snapshot()")
                    time.sleep(.01)
                f.observer.execute("""INSERT INTO faceaccess.access_log
                    (organization_id,access_point_id,request_id,occurred_at,location_time_zone,result,
                     authentication_method,liveness_result)
                    VALUES (%s,%s,gen_random_uuid(),'2026-03-08 10:00+00','UTC','GRANTED','PASSWORD','NOT_APPLICABLE')""",
                    (f.org, point))
            require(future.result(timeout=8) == before, "A page changed while its mandatory receipt was pending")
    finally:
        f.observer.execute("DROP TRIGGER test_statistics_snapshot ON faceaccess.audit_log")
        f.observer.execute("DROP FUNCTION faceaccess.test_statistics_snapshot()")
    after = f.call(_PATH, **scope)
    require(after["totals"] == counts(2, 2) and after["daily"] == [dict(date="2026-03-08", **counts(2, 2))]
            and after["breakdown"]["items"][1] == dict(authentication_method="PASSWORD", **counts(2, 0)),
            "The fresh report did not reconcile the newly committed decision")


def indexed_plans(f, port, admin, point):
    points = [r["access_point_id"] for r in rows(f, """SELECT access_point_id FROM faceaccess.access_point
        WHERE organization_id=%s ORDER BY access_point_id""", f.org)]
    f.observer.execute("""INSERT INTO faceaccess.access_log
        (organization_id,access_point_id,request_id,occurred_at,location_time_zone,result,authentication_method,liveness_result)
        SELECT %s,ids[1+mod(n-1,cardinality(ids))],gen_random_uuid(),
               timestamptz '2025-01-01 00:00+00'+n*interval '15 minutes','UTC','GRANTED','PASSWORD','NOT_APPLICABLE'
        FROM generate_series(1,22000) n CROSS JOIN (SELECT %s::bigint[] AS ids) points""", (f.org, points))
    f.observer.execute("ANALYZE faceaccess.access_log")
    with connect(port, admin, "statistics562_plan") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (f.org,))
        conn.execute("SET LOCAL ROLE faceaccess_access_statistics_owner")
        for selected in (None, point):
            plan = conn.execute("""EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
                SELECT timezone('UTC',occurred_at)::date AS day, count(*),
                       count(*) FILTER (WHERE result='GRANTED'),count(*) FILTER (WHERE result='DENIED')
                FROM faceaccess.access_log WHERE organization_id=%s
                  AND occurred_at>=timestamptz '2025-02-27 00:00+00'
                  AND occurred_at<timestamptz '2025-03-04 00:00+00'
                  AND (%s::bigint IS NULL OR access_point_id=%s)
                  AND timezone('UTC',occurred_at)::date>=date '2025-03-01'
                  AND timezone('UTC',occurred_at)::date<date '2025-03-02'
                GROUP BY day""", (f.org, selected, selected)).fetchone()["QUERY PLAN"][0]["Plan"]
            expected = {"access_log_tenant_time_idx", "access_log_tenant_history_idx"} if selected is None else {
                "access_log_tenant_point_time_idx"
            }
            pending, indexes = [plan], set()
            while pending:
                node = pending.pop()
                if "Index Name" in node:
                    indexes.add(node["Index Name"])
                pending.extend(node.get("Plans", []))
            require(plan["Actual Rows"] == 1 and bool(indexes & expected),
                    f"Aggregate plan with point filter={selected is not None} used {sorted(indexes)}")
            print(f"56.2 plan with point filter={selected is not None}: {', '.join(sorted(indexes))}", flush=True)


def recover(f, port, admin, postgres_bin, receipts, marker):
    for role, query in (
        ("history_reader", "SELECT metadata FROM faceaccess.audit_log"),
        ("history_reader", "SELECT * FROM faceaccess.gate_event"),
        ("user_admin", "SELECT faceaccess_api.admin_access_statistics(1,1,1,1,current_date,current_date+1,'UTC',NULL,NULL,'none')"),
    ):
        permission_denied(port, role, query)
    with connect(port, admin, "statistics562_owner_acl") as conn:
        conn.execute("SET LOCAL ROLE faceaccess_access_statistics_owner")
        for table, column in (("access_log", "user_id"), ("access_log", "device_id"), ("audit_log", "metadata")):
            require(not conn.execute("SELECT has_column_privilege(current_user,%s,%s,'SELECT') AS allowed",
                                     ("faceaccess."+table, column)).fetchone()["allowed"],
                    "Aggregate definer gained private columns")
    before = receipts()
    f.observer.close()
    change_db(port, admin, postgres_bin, f.directory, lambda: f.call(_PATH, 503, **_SCOPE))
    f.observer = f.stack.enter_context(connect(port, admin, "statistics562_recovered", autocommit=True))
    require(receipts() == before, "Database outage left a statistics receipt")
    f.call(_PATH, **_SCOPE)
    f.history_channel.close()
    f.call(_PATH, 503, **_SCOPE)
    f.call("users/list")
    channel, _ = start_worker(f.stack, port, "history_reader", f.limiter)
    client = PrivateClient(channel, response_limit=HISTORY_RESPONSE_LIMIT)
    app = partial(create_administrator_app, **(f.clients | {"access_statistics": client, "history": client}))
    origin, context = f.stack.enter_context(tls_server(app, f.root))
    request = partial(post, origin, context)
    result, _ = request(_PATH, {"organization": f.org, **_SCOPE}, token=f.token, status=200)
    history, _ = request("access-history/list", {"organization": f.org, "from_at": "2026-03-08T05:00:00Z",
                                                "to_at": "2026-03-09T04:00:00Z"}, token=f.token, status=200)
    require(len(history["items"]) == result["totals"]["total"], "Step 55 history disagreed with statistics after recovery")
    allowed_receipts = receipts()
    f.observer.execute("""DELETE FROM faceaccess.role_capability
        WHERE organization_id=%s AND role_id=%s AND capability_code='view_access_logs'""",
        (f.org, f.roles["Administrator"]))
    denied, _ = request(_PATH, {"organization": f.org, **_SCOPE}, token=f.token, status=403)
    session = rows(f, "SELECT revoked_at FROM faceaccess.auth_session WHERE organization_id=%s AND user_id=%s",
                   f.org, f.subject.user_id)
    require(denied == {"status": "denied"} and session[0]["revoked_at"] is not None
            and receipts() == allowed_receipts, "Removing the live capability left a usable statistics session")
    absent((marker, f.phrase, f.phc, f.token, f.refresh.split("=", 1)[1]),
           (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("56.2 recovery: database restart, worker replacement, history reconciliation, capability revocation and redaction",
          flush=True)


def accept(f, port, admin, point, receipts, postgres_bin):
    marker = calendar_and_contracts(f, point)
    one_snapshot(f, point)
    indexed_plans(f, port, admin, point)
    audit_high_water = rows(f, "SELECT max(audit_log_id) AS id FROM faceaccess.audit_log WHERE organization_id=%s",
                           f.org)[0]["id"]

    def snapshot():
        return rows(f, """SELECT
            (SELECT md5(string_agg(to_jsonb(x)::text,E'\\n' ORDER BY access_log_id))
             FROM faceaccess.access_log x WHERE organization_id=%s) AS access,
            (SELECT md5(string_agg(to_jsonb(x)::text,E'\\n' ORDER BY audit_log_id))
             FROM faceaccess.audit_log x WHERE organization_id=%s AND audit_log_id<=%s) AS audit""",
                    f.org, f.org, audit_high_water)

    original = snapshot()
    live_authority_and_bounds(f, port, _SCOPE, receipts, path=_PATH, receipt_action=_ACTION)
    recover(f, port, admin, postgres_bin, receipts, marker)
    require(snapshot() == original, "Statistics mutated historical access or audit records")
    print("56.2 passed: aggregate reconciliation, calendar boundaries, one snapshot and historical preservation", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], acceptance=partial(accept, postgres_bin=sys.argv[3]))
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"56.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"56.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"56.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
