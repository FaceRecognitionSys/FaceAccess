"""Exercise the 0035 opt-in migration through the ordinary disposable application."""
import sys
from uuid import UUID, uuid4

from activation_concurrency import connect, verify_target_environment
from psycopg.errors import InsufficientPrivilege
from user_management_api_smoke import api_fixture


def authority(port, admin):
    with connect(port, admin, "cutover", autocommit=True) as db:
        assert db.execute("""SELECT count(*) AS n FROM pg_class WHERE relnamespace='faceaccess'::regnamespace
            AND relkind='r' AND relrowsecurity AND relforcerowsecurity""").fetchone()["n"] == 23
        assert db.execute("SELECT count(*) AS n FROM faceaccess.schema_migrations").fetchone()["n"] == 35
        for active, deleted in ((True, False), (False, False), (False, True)):
            with db.transaction():
                db.execute("ALTER TABLE faceaccess.organization DISABLE TRIGGER initialize_revision")
                o = db.execute("""INSERT INTO faceaccess.organization(name,slug,address,is_active,deleted_at,updated_at)
                    VALUES('Legacy',%s,'Synthetic',%s,CASE WHEN %s THEN now() END,now()) RETURNING organization_id""",
                    (str(uuid4()),active,deleted)).fetchone()["organization_id"]
                db.execute("ALTER TABLE faceaccess.organization ENABLE TRIGGER initialize_revision")
            with db.transaction(force_rollback=True):
                assert db.execute("SELECT lifecycle.backfill(%s) ok",(o,)).fetchone()["ok"]
            assert db.execute("SELECT lifecycle.backfill(%s) ok",(o,)).fetchone()["ok"]
            assert not db.execute("SELECT lifecycle.backfill(%s) ok",(o,)).fetchone()["ok"]
            with connect(port,"fa_step43_reader","restricted") as reader:
                try:
                    assert reader.execute("SELECT lifecycle.pin(%s,1)",(o,)).fetchone()["pin"] == 1 and active
                except InsufficientPrivilege:
                    assert not active
        assert not db.execute("""SELECT FROM pg_class WHERE relnamespace='lifecycle'::regnamespace
            AND relkind='r' AND NOT (relrowsecurity AND relforcerowsecurity)""").fetchone()
        print("0035 migration and interrupted backfill passed", flush=True)


def rights(client):
    expected = {
        "transition": {"change","status"},
        "supervisor": {"exited"},
        "gateway": {"admit","challenge","outcome"},
        "reader": {"pin"},
        "notify_delivery": {"pin"},
        "notify_receipts": set(),
        "manual_gate": {"pin"},
        "user_admin": {"pin"},
    }
    for role, names in expected.items():
        conn = client(role)
        calls = conn.execute("""SELECT proname FROM pg_proc WHERE pronamespace='lifecycle'::regnamespace
            AND has_function_privilege(oid,'EXECUTE')""").fetchall()
        assert sorted(row["proname"] for row in calls) == sorted(names), role
        assert not conn.execute("""SELECT FROM pg_class WHERE relnamespace='lifecycle'::regnamespace
           AND relkind='r' AND has_any_column_privilege(oid,'SELECT,INSERT,UPDATE,REFERENCES')""").fetchone()
        assert not conn.execute("""SELECT FROM pg_roles WHERE rolname=current_user
            AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)""").fetchone()
    assert not client("notify_delivery").execute("""SELECT FROM pg_proc WHERE pronamespace='faceaccess_api'::regnamespace
       AND proname IN ('prepare_notification','finish_notification') AND has_function_privilege(oid,'EXECUTE')""").fetchone()


def install(stack, db, org, sibling):
    import os
    import json
    from pathlib import Path
    from unittest.mock import patch
    from backend import lifecycle_authority
    db.execute(Path("database/bootstrap/isolated_121_cutover.sql").read_text())
    cohort = json.dumps({org: 1, sibling: 1})
    stack.enter_context(patch.dict(os.environ, FACEACCESS_ISOLATED_EPOCHS=cohort))
    stack.enter_context(patch.object(lifecycle_authority, "_COHORT", lifecycle_authority._cohort()))
    print("0035 cutover installed", flush=True)


def transport(f, port, point):
    from backend.lifecycle_transport import run_gateway, run_exit_monitor
    from backend.notification_delivery import NotificationDelivery
    from notification_provider_workflow_acceptance import NotificationFixture
    from notification_preferences_acceptance import start
    from activation_concurrency import SERVICE_LOGINS
    from activation_runtime_integration import worker_options
    from backend.contact_custody import contact_key_provider
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from notification_delivery_acceptance import running
    from backend.notification_preferences import DestinationVerifier
    from backend.initial_admin_activation import ActivationDatabase
    from datetime import datetime, timezone, timedelta
    from functools import partial
    import json

    token = uuid4().hex
    class Inbox(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def do_POST(self):
            assert self.path == "/challenge" and self.headers["Authorization"] == "Bearer "+token
            self.server.record = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if hasattr(self.server,"accepted"):
                self.server.accepted.set()
                self.server.release.wait(4)
                return
            self.send_response(204)
            self.end_headers()

    inbox = f.stack.enter_context(running(ThreadingHTTPServer(("127.0.0.1", 0), Inbox)))
    n = NotificationFixture(f, port, point)
    uid = n.configure(1,("EMAIL","WHATSAPP"))
    for name in ("gateway","supervisor"):
        SERVICE_LOGINS[name] = "fa_step43_"+name
    custody,_ = start(f,contact_key_provider,(f.key,f.key_ref),{"open_only":True})
    monitor,_ = start(f,run_exit_monitor,(worker_options(port,'supervisor','exit'),))
    gateway, process = start(f,run_gateway,(worker_options(port,"gateway","transport"),
        monitor._connection,custody._connection,{f.org:n.routes}),
        {"challenges":{f.org:(inbox.server_address[1],token)}})
    routes = {f.org:{ch:route.route for ch,route in n.routes.items()}}
    worker = NotificationDelivery(n.db,routes,None,None,gateway=gateway)
    try:
        n.tick()
        raise AssertionError("Legacy sender bypass")
    except PermissionError:
        pass
    n.wa.status = 429
    row = n.source(uid)
    assert worker.tick(f.org)==2
    jobs = n.jobs(row)
    assert jobs["EMAIL"]["status"]=="SENT" and jobs["WHATSAPP"]["status"]=="RETRY"
    n.make_retry_due(jobs["WHATSAPP"])
    n.wa.status = 200
    assert worker.tick(f.org)==1 and worker.tick(f.org)==0
    assert len(n.smtp.received)==1 and len(n.wa.calls)==2
    assert n.jobs(row)["WHATSAPP"]["status"]=="SENT"
    verifier = DestinationVerifier(ActivationDatabase(partial(connect,port,"fa_step43_notify_verify","verify"),
        "notify_verify",scalar=True),None,gateway,{f.org:("EMAIL",)})
    fields = dict(org=f.org,user=uid,session=uuid4().hex,channel="EMAIL",
        until=(datetime.now(timezone.utc)+timedelta(minutes=2)).isoformat())
    issued = verifier("issue",**fields)
    assert issued and inbox.record["challenge_id"]==issued["challenge_id"]
    assert not gateway.call("challenge",org=f.org,user=uid,channel="EMAIL",epoch=2,attempt=str(uuid4()),
                            code=inbox.record["code"],until=fields["until"])
    assert verifier("confirm",**fields,challenge_id=issued["challenge_id"],code=inbox.record["code"])=={"verified":True}
    assert verifier("confirm",**fields,challenge_id=issued["challenge_id"],code=inbox.record["code"]) is None
    n.wa.status = None
    lost = n.source(uid)
    assert worker.tick(f.org)==2 and worker.tick(f.org)==0
    uncertain = n.jobs(lost)["WHATSAPP"]
    assert uncertain["last_error_code"]=="OUTCOME_UNKNOWN"
    event = dict(channel="WHATSAPP",route="fixture-wa",occurrence=uncertain["idempotency_key"],
                 message="wamid.late",event="provider:"+uuid4().hex+uuid4().hex,status="ACCEPTED")
    assert n.receipts.call("receipt",org=f.foreign.organization_id,**event) is None
    assert n.receipts.call("receipt",org=f.org,**event)=={"recorded":True}
    assert n.receipts.call("receipt",org=f.org,**event)=={"recorded":False}
    assert worker.tick(f.org)==0 and len(n.wa.calls)==3
    assert not f.observer.execute("SELECT FROM lifecycle.admission WHERE NOT exited").fetchone()
    print("121 local SMTP, WhatsApp retry, destination challenge and legacy refusal passed",flush=True)
    return n, worker, process, monitor, inbox, uid


def verify_application(port, admin):
    from time import time
    import jwt
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from backend.platform_approval import Change
    from backend.lifecycle_platform import Platform
    from manual_gate_acceptance import ManualFixture
    from activation_concurrency import SERVICE_LOGINS
    SERVICE_LOGINS["manual_gate_simulator"] = "fa_step43_manual_gate_simulator"
    from access_control_acceptance import fixture, direct, proof, authorize, password_result, face_result, face
    from administrator_login_acceptance import audit_failure
    from psycopg.errors import RaiseException
    with fixture(port, admin, before_workers=install) as s:
        f = s.f
        org, other, db = f.org, f.foreign.organization_id, f.observer
        keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        actors = [uuid4(),uuid4()]
        def pair(n, action="suspend", original=None, lifetime=50):
            reason = dict(suspend="security_hold", reactivate="hold_cleared", delete="tenant_closed")[action]
            req = original or Change(org, action, str(n), reason, uuid4())
            now = int(time())
            return (req, *(jwt.encode(dict(req.claims(), sub=str(user), purpose=purpose, iat=now-1,
                exp=now+lifetime, mfa_at=now-2, iss="isolated-platform", aud="platform-lifecycle"),
                key, algorithm="EdDSA") for key,user,purpose in zip(keys,actors,("operate","review"))))
        def client(purpose):
            return f.stack.enter_context(connect(port, "fa_step43_"+purpose, "private_application", autocommit=True))
        platform = Platform(client("transition"), *(k.public_key() for k in keys))
        rights(client)
        direct(s)
        password_result(s,"GRANTED")
        face_result(s,"GRANTED")
        assert f.call("users/list")["users"]
        print("121 login, permissions, scoped privileges, subject enrollment, password and face passed",flush=True)
        manual = ManualFixture(f, port, admin)
        notifications, worker, process, monitor, inbox, uid = transport(f,port,manual.point)
        first = pair(1)
        from gate_outcome_acceptance import harness_simulation
        from backend.lifecycle_authority import pin
        advance, model = harness_simulation(port,manual.controller)
        for operation in ("STOP","CLOSE"):
            safe = manual.http(manual.request(operation))
            assert not platform.change(*first)
            assert manual.command(safe)["status"]=="PENDING"
            _,routine,args = manual.ack_call(safe)
            with client("manual_gate_simulator") as ack, ack.transaction():
                from activation_concurrency import api
                pin(ack,org)
                assert api(ack,routine,args)[routine]=="ACKNOWLEDGED"
            assert not platform.change(*first)
            model.obstacle(False)
            started, events=model.begin(UUID(safe["command_id"]))
            assert started
            assert model.record(events[0] if events else advance())=="COMPLETED"
        def rollback(action, bundle, **kwargs):
            with audit_failure(db, "org121_"+action):
                try:
                    platform.change(*bundle,**kwargs)
                    raise AssertionError("Missing audit failure")
                except RaiseException:
                    pass
        rollback("draining",first)
        assert platform.status(first[0]) is None
        client_reader = client("reader")
        from threading import Event
        from datetime import datetime, timezone, timedelta
        from concurrent.futures import ThreadPoolExecutor
        from backend.activation_crypto import VerificationUnavailable
        from backend.activation_crypto import new_token
        from time import sleep
        inbox.accepted, inbox.release = Event(), Event()
        attempt = uuid4()
        def race_challenge():
            try:
                worker.gateway.call("challenge",org=org,epoch=1,attempt=str(attempt),
                    user=uid,channel="EMAIL",until=(datetime.now(timezone.utc)+timedelta(minutes=2)).isoformat(),
                    code=new_token())
            except VerificationUnavailable:
                return True
            return False
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(race_challenge)
            assert inbox.accepted.wait(7)
            process.kill()
            process.join(4)
            assert process.exitcode is not None and future.result()
            inbox.release.set()
        live = db.execute("SELECT incarnation FROM lifecycle.admission WHERE org=%s AND attempt=%s AND NOT exited",
                          (org,attempt)).fetchone()["incarnation"]
        assert not monitor.call("exited",org=org,incarnation=str(live))
        stale = proof(s)
        opened = manual.http(manual.request())
        from concurrent.futures import ThreadPoolExecutor
        from time import sleep
        with ThreadPoolExecutor(1) as pool:
            with db.transaction():
                db.execute("SELECT pg_advisory_xact_lock(%s)",(org,))
                blocked = pool.submit(platform.change,*first)
                for _ in range(40):
                    if db.execute("SELECT pg_backend_pid()=ANY(pg_blocking_pids(%s)) waiting",
                                  (platform.db.info.backend_pid,)).fetchone()["waiting"]:
                        break
                    sleep(.005)
                else:
                    raise AssertionError("Missing transition lock wait")
                assert client_reader.execute("SELECT lifecycle.pin(%s,1)",(other,)).fetchone()["pin"]==1
            assert blocked.result()
        assert platform.status(first[0]) == "DRAINING"
        assert manual.command(opened)["status"] == "CANCELLED"
        assert not platform.change(*first,finish=True)
        gw = client("gateway")
        assert gw.execute("SELECT lifecycle.outcome(%s,%s,%s,NULL,'UNKNOWN',NULL)",
                          (org,attempt,live)).fetchone()["outcome"]
        for _ in range(50):
            if monitor.call("exited",org=org,incarnation=str(live)):
                break
            sleep(.02)
        else:
            raise AssertionError("No independent transport closure")
        assert not monitor.call("exited",org=org,incarnation=str(live))
        print("121 gateway loss after acceptance blocked suspension until durable quarantine and witnessed exit",flush=True)
        assert not platform.change(*pair(1, original=first[0], lifetime=39), finish=True)
        rollback("suspended",first,finish=True)
        assert platform.status(first[0])=="DRAINING"
        assert platform.change(*first, finish=True)
        assert platform.status(first[0]) == "SUSPENDED"
        try:
            gw.execute("SELECT lifecycle.challenge(%s,1,%s,'EMAIL',%s,%s,now()+interval '10 seconds')",
                       (org,uid,uuid4(),uuid4()))
            raise AssertionError("Admission while suspended")
        except InsufficientPrivilege:
            pass
        assert not platform.change(*first)
        old_worker = client("user_admin")
        try:
            old_worker.execute("SELECT faceaccess_api.admin_user_list(%s,1,1,1,NULL,NULL,NULL)",(org,))
            raise AssertionError("Unversioned worker")
        except InsufficientPrivilege:
            pass
        reactivation = pair(2,"reactivate")
        rollback("active",reactivation)
        assert platform.change(*reactivation)
        authorize(s,stale,503)
        face(s,uuid4(),503)
        assert db.execute("SELECT count(*) n FROM faceaccess.access_log WHERE organization_id=%s AND device_id IS NOT NULL",(org,)).fetchone()["n"]==2
        assert client("reader").execute("SELECT lifecycle.pin(%s,1)",(other,)).fetchone()["pin"] == 1
        assert not db.execute("SELECT FROM faceaccess.auth_session WHERE organization_id=%s AND revoked_at IS NULL",(org,)).fetchone()
        assert not db.execute("SELECT FROM faceaccess.auth_refresh_token WHERE organization_id=%s AND revoked_at IS NULL",(org,)).fetchone()
        again = pair(3)
        assert platform.change(*again) and platform.change(*again,finish=True)
        deletion = pair(4,"delete")
        rollback("deleted",deletion)
        assert platform.change(*deletion) and not platform.change(*pair(5,"reactivate"))
        print("121 passed platform transitions, stale requests, pending OPEN, sibling and session revocation", flush=True)


if __name__ == "__main__":
    port, admin = int(sys.argv[1]), sys.argv[2]
    verify_target_environment(port)
    authority(port, admin)
    verify_application(port, admin)
