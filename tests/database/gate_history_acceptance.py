"""Step 65 bounded HTTPS history, tenant isolation and recovery acceptance."""

import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import partial
from uuid import UUID, uuid4

from activation_concurrency import SERVICE_LOGINS, connect, require
from activation_runtime_integration import change_db
from administrator_login_acceptance import audit_failure
from administrator_login_smoke import post, start_worker
from backend.activation_runtime import PrivateClient
from backend.administrator_auth import create_administrator_app
from biometric_management_smoke import rows
from gate_outcome_acceptance import harness_simulation
from manual_gate_acceptance import ManualFixture
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture, tls_server


COMMANDS = "gate-history/commands/list"
EVENTS = "gate-history/events/list"


def window(start, end):
    return dict(from_at=start.isoformat(), to_at=end.isoformat())


def read(f, path, expected=200, *, bearer=None, **fields):
    f.now[0] += 300
    answer,_ = f.request(path,{"organization":f.org,**fields},token=f.token if bearer is None else bearer,status=expected)
    if expected>=400:
        require(answer == {"status":"denied"},"Gate history exposed a denial detail")
    return answer


def data(c):
    f = c.f
    start = datetime.now(timezone.utc).replace(microsecond=0)-timedelta(hours=1)
    end = start+timedelta(hours=2)
    stamp = start+timedelta(minutes=10)
    marker = "synthetic raw private history marker"
    for moment, count in ((start,1),(stamp,56),(end,1)):
        f.observer.execute("""INSERT INTO faceaccess.gate_command(organization_id,access_point_id,device_id,command_id,command_type,
            source,reason_code,requested_at,expires_at) SELECT %s,%s,%s,gen_random_uuid(),'CLOSE','MANUAL',%s,%s,%s
            FROM generate_series(1,%s)""",(f.org,c.point,c.controller.device,marker,moment,moment+timedelta(seconds=2),count))
        f.observer.execute("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,event_id,event_type,severity,occurred_at,error_code)
            SELECT %s,%s,gen_random_uuid(),'GATE_FAULT','WARNING',%s,%s FROM generate_series(1,%s)""",
            (f.org,c.point,moment,marker,count))

    advance, model = harness_simulation(c.port,c.controller)
    command = c.http(c.request())
    require(c.invoke(c.ack_call(command)) == "ACKNOWLEDGED", "Accepted command fixture failed")
    require(model.begin(UUID(command["command_id"]))[0] and model.record(advance()) == "COMPLETED",
            "Step 64 outcome fixture failed")
    accepted = c.http(c.request("STOP"))
    require(c.invoke(c.ack_call(accepted)) == "ACKNOWLEDGED", "Acknowledged-only command fixture failed")
    return start,end,marker,command,accepted


def paging(c, start, end, marker, completed, accepted):
    f = c.f
    scope = window(start,end)
    filters = {COMMANDS:dict(access_point_id=c.point,device_id=c.controller.device,source="MANUAL",command_type="CLOSE",status="PENDING"),
               EVENTS:dict(access_point_id=c.point,event_type="GATE_FAULT",severity="WARNING")}
    cursors = {}
    for path, selection in filters.items():
        first = read(f,path,**scope,**selection)
        require(len(first["items"]) == 50 and first["next_cursor"],"Gate history page was not bounded")
        cursors[path] = first["next_cursor"]
        second = read(f,path,**scope,**selection,cursor=cursors[path])
        items = first["items"]+second["items"]
        key = "gate_command_id" if path == COMMANDS else "gate_event_id"
        instant = "requested_at" if path == COMMANDS else "occurred_at"
        require(len(items) == 57 and second["next_cursor"] is None and [item[key] for item in items]
                == sorted({item[key] for item in items},reverse=True),"Equal-timestamp pages were not stable")
        require(datetime.fromisoformat(items[-1][instant]) == start and all(item["provenance"] == "UNSPECIFIED" for item in items),
                "Half-open range or legacy provenance differed")
        require(marker not in str(items) and all("operator_session_id" not in item and "error_code" not in item for item in items),
                "Raw metadata appeared in history")
        read(f,path,403,**scope,cursor=cursors[path])
        read(f,path,403,**scope,**selection,cursor=str(uuid4()))
    read(f,EVENTS,403,**scope,**filters[EVENTS],cursor=cursors[COMMANDS])
    read(f,COMMANDS,403,**scope,**filters[COMMANDS],cursor=cursors[EVENTS])
    read(f,COMMANDS,403,**window(start+timedelta(seconds=1),end),**filters[COMMANDS],cursor=cursors[COMMANDS])
    gate = read(f,COMMANDS,**scope,access_point_id=c.point,status="COMPLETED")["items"][0]
    require(gate["command_id"] == completed["command_id"] and gate["acknowledged_at"] < gate["completed_at"]
            and gate["provenance"] == "SIMULATED", "Completed simulation history differed")
    open_state = read(f,COMMANDS,**scope,access_point_id=c.point,status="ACKNOWLEDGED")["items"][0]
    require(open_state["command_id"] == accepted["command_id"] and open_state["completed_at"] is None,
            "Acknowledgement was presented as completion")
    event = f.call(EVENTS,**scope,device_id=c.controller.device,event_type="GATE_OPENED")["items"][0]
    require(event["gate_command_id"] == gate["gate_command_id"] and event["provenance"] == "SIMULATED",
            "Simulated event lost command linkage")
    require(f.call(EVENTS,**scope,event_type="GATE_FAULT")["items"][0]["device_id"] is None,"Nullable historical device was lost")
    return cursors,filters


def auth_and_failure(c, start, end, port, admin, pg_bin, cursors, filters):
    f = c.f
    scope = window(start,end)
    f.call(COMMANDS,403,**scope,bearer="bad-token")
    f.call(EVENTS,403,**scope,organization=f.foreign.organization_id)
    for path in (COMMANDS,EVENTS):
        f.call(path,422,**window(start,start+timedelta(days=31,microseconds=1)))
        f.call(path,422,**scope,page_size=51)
        f.call(path,422,**scope,device_id="1")
        f.call(path,422,**{**scope,"from_at":"2026-01-01T00:00:00+01:00"})
        f.call(path,**window(end-timedelta(days=31),end))

    _, token = c.session(age=299.4)
    with ThreadPoolExecutor(max_workers=1) as executor, f.observer.transaction():
        f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)",(f.org,))
        f.now[0] += 300
        pending = executor.submit(f.request,EVENTS,{"organization":f.org,**scope},token=token,status=403)
        from biometric_authorization_acceptance import wait_for_advisory
        wait_for_advisory(f,"runtime_gate_history_441")
        f.observer.execute("SELECT pg_sleep(.65)")
    require(pending.result(timeout=5)[0] == {"status":"denied"},"MFA expiry during lock wait did not fail closed")
    receipt_query = "SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND action='step65_event_history_read'"
    before = rows(f,receipt_query,f.org)
    with audit_failure(f.observer,"step65_event_history_read"):
        f.call(EVENTS,503,**scope)
    require(rows(f,receipt_query,f.org) == before,"A failed read audit committed")
    change_db(port,admin,pg_bin,f.directory,lambda:f.call(EVENTS,503,**scope))
    f.observer = f.stack.enter_context(connect(port,admin,"gate65_recovery",autocommit=True))
    require(len(f.call(EVENTS,**scope,**filters[EVENTS],cursor=cursors[EVENTS])["items"]) == 7,"Cursor did not survive database recovery")
    f.gate_history_channel.close()
    f.call(COMMANDS,503,**scope)
    channel,_ = start_worker(f.stack,port,"gate_history",f.limiter)
    origin, context = f.stack.enter_context(tls_server(partial(create_administrator_app,
        **(f.clients|{"gate_history":PrivateClient(channel)})),f.root))
    f.now[0] += 300
    page,_ = post(origin,context,COMMANDS,{"organization":f.org,**scope,**filters[COMMANDS],"cursor":cursors[COMMANDS]},token=f.token,status=200)
    require(len(page["items"]) == 7,"Fresh worker lost the existing cursor")


def query_plans(c, admin, start, end):
    f = c.f
    f.observer.execute("""INSERT INTO faceaccess.gate_command(organization_id,access_point_id,device_id,command_id,command_type,source,requested_at,expires_at)
        SELECT %s,%s,%s,gen_random_uuid(),'STOP','MANUAL',%s-n*interval '1 minute',%s-n*interval '1 minute'+interval '2 seconds'
        FROM generate_series(1,4000) n""",(f.org,c.other_point,c.other.device,start,start))
    f.observer.execute("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,event_id,event_type,severity,occurred_at)
        SELECT %s,%s,gen_random_uuid(),'GATE_FAULT','WARNING',%s-n*interval '1 minute' FROM generate_series(1,4000) n""",(f.org,c.other_point,start))
    with connect(c.port,admin,"gate65_query_plan") as conn:
        conn.execute("ANALYZE faceaccess.gate_command")
        conn.execute("ANALYZE faceaccess.gate_event")
        conn.execute("SELECT faceaccess.set_tenant_context(%s)",(f.org,))
        conn.execute("SET LOCAL ROLE faceaccess_gate_history_owner")
        for table, instant, key in (("gate_command","requested_at","gate_command_id"),("gate_event","occurred_at","gate_event_id")):
            for filtered in (False,True):
                point = "AND access_point_id=%s" if filtered else ""
                args = (f.org,start-timedelta(days=2),end)+((c.point,) if filtered else ())
                plan = conn.execute(f"""EXPLAIN (ANALYZE,FORMAT JSON) SELECT {key},{instant} FROM faceaccess.{table}
                    WHERE organization_id=%s AND {instant}>=%s AND {instant}<%s {point}
                    ORDER BY {instant} DESC,{key} DESC LIMIT 51""",args).fetchone()["QUERY PLAN"][0]["Plan"]
                name = table+("_point_history_idx" if filtered else "_history_idx")
                require(name in str(plan) and plan["Actual Rows"]<=51,f"Expected bounded index scan on {name}")


def run(port, admin, pg_bin):
    for role in ("manual_gate_simulator","gate_outcome"):
        SERVICE_LOGINS[role] = "fa_step43_"+role
    with api_fixture(port,admin,facilities=True,devices=True,manual_gate=True,gate_history=True,history=True) as f:
        c = ManualFixture(f,port,admin)
        start,end,marker,completed,accepted = data(c)
        counts = """SELECT (SELECT count(*) FROM faceaccess.gate_command) AS commands,(SELECT count(*) FROM faceaccess.gate_event) AS events,
            (SELECT count(*) FROM faceaccess.access_log) AS access,(SELECT count(*) FROM faceaccess.auth_session) AS sessions"""
        before = rows(f,counts)
        cursors,filters = paging(c,start,end,marker,completed,accepted)
        for statement in ("SELECT * FROM faceaccess.auth_session","SELECT * FROM faceaccess.gate_event",
                          "UPDATE faceaccess.gate_command SET status='COMPLETED'","SET ROLE faceaccess_gate_history_owner"):
            permission_denied(port,"gate_history",statement)
        require(f.call("access-history/list",**window(start,end))["items"] == [],"Gate outcomes polluted authorization history")
        auth_and_failure(c,start,end,port,admin,pg_bin,cursors,filters)
        # One synthetic session was created to exercise the MFA boundary.
        expected = before[0] | {"sessions":before[0]["sessions"]+1}
        require(rows(f,counts) == [expected],"Gate history changed stored commands, events, access decisions or sessions")
        query_plans(c,admin,start,end)
        with api_fixture(port,admin,gate_history=True,omit_capability="view_access_logs") as foreign:
            foreign.call(EVENTS,403,**window(start,end))
            foreign.observer.execute("INSERT INTO faceaccess.role_capability(organization_id,role_id,capability_code) VALUES(%s,%s,'view_access_logs')",
                                     (foreign.org,foreign.roles["Administrator"]))
            # Capability changes revoke the prior session. A synthetic fresh session proves cursor tenant binding independently.
            other = ManualFixture.__new__(ManualFixture)
            other.f,other.actor,other.issuer = foreign,foreign.subject.user_id,c.issuer.__class__(foreign.clients["signing_key"])
            _, token = other.session()
            foreign.call(EVENTS,403,bearer=token,**window(start,end),**filters[EVENTS],cursor=cursors[EVENTS])
            require(foreign.call(EVENTS,bearer=token,**window(start,end))["items"] == [],"Foreign tenant gate events leaked")
    print("65 passed: HTTPS, indexes, keyset and tenant/filter binding, MFA, audit rollback and recovery",flush=True)


if __name__ == "__main__":
    run(int(sys.argv[1]),sys.argv[2],sys.argv[3])
