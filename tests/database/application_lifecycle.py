"""Exercise the 0035 opt-in migration through the ordinary disposable application."""
import sys
from uuid import UUID, uuid4
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))

from activation_concurrency import connect, verify_target_environment
from psycopg.errors import InsufficientPrivilege
from datetime import datetime, timezone, timedelta
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from time import sleep, monotonic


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
        assert not db.execute("""SELECT 1 FROM pg_class WHERE relnamespace='lifecycle'::regnamespace
            AND relkind='r' AND NOT (relrowsecurity AND relforcerowsecurity)""").fetchone()
        print("0035 migration and interrupted backfill passed", flush=True)


def catalog(db):
    return [row["contract"] for row in db.execute("""
        SELECT concat_ws(' | ',p.oid::regprocedure::text,pg_get_userbyid(p.proowner),
            pg_get_function_result(p.oid),
            coalesce((SELECT string_agg(pg_get_userbyid(a.grantee),',' ORDER BY pg_get_userbyid(a.grantee) COLLATE "C")
              FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
              WHERE a.grantee<>p.proowner AND a.privilege_type='EXECUTE'),'-')) contract
        FROM pg_proc p WHERE p.pronamespace IN ('faceaccess_api'::regnamespace,'lifecycle'::regnamespace)
        ORDER BY p.oid::regprocedure::text COLLATE "C"
    """)]


def verify_catalog(db):
    contract = Path(__file__).with_name("lifecycle_contracts.txt").read_text(encoding="utf8").splitlines()
    actual = catalog(db)
    assert actual == contract, set(actual).symmetric_difference(contract)
    assert not db.execute("""SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner
        WHERE pronamespace IN ('faceaccess_api'::regnamespace,'lifecycle'::regnamespace)
        AND (r.rolcanlogin OR r.rolbypassrls OR r.rolsuper OR EXISTS(
            SELECT FROM aclexplode(p.proacl) x WHERE x.grantee<>r.oid AND x.is_grantable))""").fetchone()
    print("121 exact signatures, owners, return types and grants",len(actual),flush=True)
    from backend.offline_configuration import GRANTS
    expected = {key:set(names) for key,names in GRANTS.items()}
    expected["provisioning"].update(expected.pop("enrollment_approval"))
    expected["authentication"] = expected.pop("enrollment")
    expected["notify_delivery"] -= {"finish_notification","prepare_notification"}
    expected["notify_verify"] -= {"notification_destination"}
    expected.update(fresh_capture=expected["face_enrollment"],fresh_device=expected["device_identity"],fresh_access=expected["access_decision"])
    private = {
        "transition":{"change","status"}, "gateway":{"admit","challenge","outcome"},
        "fresh_gateway":{"admit","challenge","outcome"}, "supervisor":{"exited"},
        "provisioning":set(), "notify_receipts":set(), "reader":{"pin"}
    }
    # Compare private execution rights for every provisioned runtime login.
    for row in db.execute("""SELECT r.rolname,
            ARRAY(SELECT p.proname FROM pg_proc p WHERE p.pronamespace='lifecycle'::regnamespace
                AND has_function_privilege(r.oid,p.oid,'EXECUTE') ORDER BY p.proname) allowed
            FROM pg_roles r WHERE starts_with(r.rolname,'fa_step43_')"""):
        login = row["rolname"].removeprefix("fa_step43_")
        assert row["allowed"]==sorted(private.get(login,{"pin"} if login in expected else set())),login
    assert not db.execute("""SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(
        coalesce(p.proacl,acldefault('f',p.proowner))) g WHERE p.pronamespace='lifecycle'::regnamespace
        AND g.grantee=0 AND g.privilege_type='EXECUTE'""").fetchone()
    for routine in db.execute("""SELECT p.proname,p.oid::regprocedure::text signature,
            ARRAY(SELECT rolname FROM pg_roles WHERE starts_with(rolname,'fa_step43_')
                AND has_function_privilege(oid,p.oid,'EXECUTE') ORDER BY rolname) allowed
            FROM pg_proc p WHERE pronamespace='faceaccess_api'::regnamespace"""):
        wanted = sorted("fa_step43_"+name for name,allowed in expected.items() if routine["proname"] in allowed)
        assert routine["allowed"]==wanted, routine["signature"]
    assert not db.execute("""SELECT 1 FROM pg_roles r WHERE starts_with(rolname,'fa_step43_')
        AND (rolbypassrls OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication
          OR (SELECT count(*) FROM pg_auth_members WHERE member=r.oid)<>1
          OR EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid AND (set_option OR admin_option))
          OR EXISTS(SELECT 1 FROM pg_namespace WHERE nspname IN ('faceaccess','faceaccess_auth_internal','faceaccess_api','lifecycle')
                AND has_schema_privilege(r.oid,oid,'CREATE'))
          OR EXISTS(SELECT 1 FROM pg_class WHERE relnamespace IN ('faceaccess'::regnamespace,'lifecycle'::regnamespace,
                'faceaccess_auth_internal'::regnamespace) AND relkind='r' AND
                (has_any_column_privilege(r.oid,oid,'SELECT,INSERT,UPDATE,REFERENCES')
                 OR has_table_privilege(r.oid,oid,'DELETE,TRUNCATE,TRIGGER'))))""").fetchone()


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
        assert not conn.execute("""SELECT 1 FROM pg_class WHERE relnamespace='lifecycle'::regnamespace
           AND relkind='r' AND has_any_column_privilege(oid,'SELECT,INSERT,UPDATE,REFERENCES')""").fetchone()
        assert not conn.execute("""SELECT 1 FROM pg_roles WHERE rolname=current_user
            AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)""").fetchone()
    assert not client("notify_delivery").execute("""SELECT 1 FROM pg_proc WHERE pronamespace='faceaccess_api'::regnamespace
       AND proname IN ('prepare_notification','finish_notification') AND has_function_privilege(oid,'EXECUTE')""").fetchone()


def retire_legacy(port, db):
    """Retire the previous disposable queue principal before granting any new generation."""
    import psycopg
    principal = "fa_step43_legacy_delivery"
    old = connect(port,principal,"legacy_sender",autocommit=True)
    pid = old.info.backend_pid
    assert db.execute("""SELECT has_function_privilege(%s,
        'faceaccess_api.prepare_notification(bigint,bigint,uuid,text,text)','EXECUTE') ok""",
        (principal,)).fetchone()["ok"]
    with db.transaction():
        db.execute("ALTER ROLE fa_step43_legacy_delivery NOLOGIN PASSWORD NULL")
        db.execute("REVOKE faceaccess_notify_delivery FROM fa_step43_legacy_delivery")
    assert db.execute("""SELECT pg_terminate_backend(pid,2000) killed FROM pg_stat_activity
        WHERE pid=%s AND usename=%s AND datname=current_database()""",(pid,principal)).fetchone()["killed"]
    try:
        old.execute("SELECT 1")
        raise AssertionError("Retired connection usable")
    except psycopg.OperationalError:
        old.close()
    try:
        with connect(port,principal,"legacy_reconnect"):
            raise AssertionError("Retired login authenticated")
    except psycopg.OperationalError:
        pass
    assert db.execute("""SELECT 1 FROM pg_authid WHERE rolname=%s AND NOT rolcanlogin
        AND rolpassword IS NULL AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=pg_authid.oid)""",
        (principal,)).fetchone()
    db.execute("DROP ROLE fa_step43_legacy_delivery")
    print("121 retired legacy credential, terminated open connection and rejected reconnect",flush=True)


def queue_contract(conn, org, active):
    from backend.lifecycle_authority import pin
    from activation_concurrency import api
    # The queue may generate at the default or configured lead. It may never
    # prepare a payload or record its own delivery result.
    for lead in ((), (24,)):
        try:
            with conn.transaction():
                pin(conn,org)
                api(conn,"generate_notifications",(org,"fixture-email","fixture-wa",*lead))
                assert active
        except InsufficientPrivilege:
            assert not active
    for query in (
        "prepare_notification(%s,1::bigint,gen_random_uuid(),'a','b')",
        "prepare_notification(%s,1::bigint,gen_random_uuid(),'a','b',24)",
        "finish_notification(%s,1::bigint,gen_random_uuid(),'UNKNOWN',NULL)",
    ):
        try:
            conn.execute("SELECT faceaccess_api."+query,(org,))
            raise AssertionError("Queue received gateway rights")
        except InsufficientPrivilege:
            pass


def install(stack, db, org, sibling):
    retire_legacy(db.info.port, db)
    import os
    import json
    from backend import lifecycle_authority
    cutover = Path("database/bootstrap/isolated_121_cutover.sql").read_text()
    # A conflicting legacy organization must abort the whole cutover.
    from psycopg.errors import RaiseException
    try:
        db.execute("BEGIN")
        db.execute("UPDATE lifecycle.state SET phase='SUSPENDED' WHERE org=%s",(org,))
        db.execute(cutover)
        raise AssertionError("Conflicting inventory accepted")
    except RaiseException:
        db.execute("ROLLBACK")
    assert not db.execute("SELECT to_regprocedure('lifecycle.status(bigint,uuid)') p").fetchone()["p"]
    db.execute(cutover)
    db.execute("""INSERT INTO lifecycle.worker_generation
        SELECT s.org,r.oid,s.revision FROM lifecycle.state s CROSS JOIN pg_roles r
        WHERE s.phase='ACTIVE' AND starts_with(r.rolname,'fa_step43_') AND r.rolcanlogin
            AND NOT starts_with(r.rolname,'fa_step43_fresh_') AND
            (has_function_privilege(r.oid,'lifecycle.pin(bigint,bigint)','EXECUTE')
             OR r.rolname='fa_step43_gateway')""")
    cohort = json.dumps({org: 1, sibling: 1})
    stack.enter_context(patch.dict(os.environ, FACEACCESS_ISOLATED_EPOCHS=cohort))
    stack.enter_context(patch.object(lifecycle_authority, "_COHORT", lifecycle_authority._cohort()))
    print("0035 cutover installed", flush=True)


def interrupted_gateway(connection, *args, **kwargs):
    """Inject process loss on the single child owned by this disposable gateway."""
    import subprocess
    from backend.lifecycle_transport import run_gateway
    original = subprocess.Popen.communicate
    def interrupt(child, *unused, **options):
        child.kill()
        child.wait(timeout=2)
        return original(child, timeout=2)
    with patch.object(subprocess.Popen,"communicate",interrupt):
        run_gateway(connection,*args,**kwargs)


def transport(f, port, point):
    from backend.lifecycle_transport import run_gateway, run_exit_monitor
    import multiprocessing
    from activation_runtime_integration import process as spawn
    from backend.activation_runtime import PrivateClient
    from backend.lifecycle_transport import DrainObserver, run_settlement
    from backend.notification_delivery import NotificationDelivery, run_notification_delivery
    from notification_provider_workflow_acceptance import NotificationFixture
    from notification_preferences_acceptance import start
    from activation_concurrency import SERVICE_LOGINS
    from activation_runtime_integration import worker_options
    from backend.contact_custody import contact_key_provider
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from notification_delivery_acceptance import running
    from backend.notification_preferences import run_notification_service
    from backend.initial_admin_activation import ActivationDatabase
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
    for name in ("gateway","supervisor","notify_verify"):
        SERVICE_LOGINS[name] = "fa_step43_"+name
    custody,_ = start(f,contact_key_provider,(f.key,f.key_ref),{"open_only":True})
    settlement,_ = start(f,run_settlement,(worker_options(port,"gateway","unknown"),))
    control, endpoint = multiprocessing.Pipe()
    f.stack.callback(control.close)
    monitor,_ = start(f,run_exit_monitor,(worker_options(port,'supervisor','exit'),),
                      {"control":endpoint,"settlement":settlement._connection})
    endpoint.close()
    job_control, job_endpoint = multiprocessing.Pipe()
    f.stack.callback(job_control.close)
    observer = DrainObserver(PrivateClient(control),PrivateClient(job_control))
    gateway, process = start(f,run_gateway,(worker_options(port,"gateway","transport"),
        monitor._connection,custody._connection,{f.org:n.routes}),
        {"challenges":{f.org:(inbox.server_address[1],token)}})
    # Terminate an actual assigned sender before its first stdin payload.
    # No capability reaches the provider. The monitor still needs a durable outcome.
    interrupted, _ = start(f,interrupted_gateway,(worker_options(port,"gateway","interrupt"),
        monitor._connection,custody._connection,{f.org:n.routes}),
        {"challenges":{f.org:(inbox.server_address[1],token)}})
    from backend.activation_crypto import new_token
    stopped = uuid4()
    assert interrupted.call("challenge",org=f.org,epoch=1,attempt=str(stopped),
                            user=uid,channel="EMAIL",until=(datetime.now(timezone.utc)+timedelta(minutes=1)).isoformat(),
                            code=new_token()) is None
    assert not hasattr(inbox,"record")
    assert f.observer.execute("""SELECT 1 FROM lifecycle.admission WHERE org=%s
        AND attempt=%s AND outcome='UNKNOWN' AND exited""",(f.org,stopped)).fetchone()
    print("121 pre-payload sender termination quarantined with zero challenges delivered",flush=True)
    routes = {f.org:{ch:route.route for ch,route in n.routes.items()}}
    job_settlement,_ = start(f,run_settlement,(worker_options(port,"gateway","job_unknown"),))
    jobs_monitor,_ = start(f,run_exit_monitor,(worker_options(port,'supervisor','jobs'),),
                           {"control":job_endpoint,"settlement":job_settlement._connection})
    job_endpoint.close()
    job_custody,_ = start(f,contact_key_provider,(f.key,f.key_ref),{"open_only":True})
    jobs_gateway,job_process = start(f,run_gateway,(worker_options(port,"gateway","jobs"),
        jobs_monitor._connection,job_custody._connection,{f.org:n.routes}))
    assert jobs_gateway.call("challenge",org=f.org,epoch=1,attempt=str(uuid4())) is None
    assert gateway.call("job",org=f.org,epoch=1,attempt=str(uuid4()),job=1) is None
    worker = NotificationDelivery(n.db,routes,None,None,gateway=jobs_gateway)
    try:
        n.tick()
        raise AssertionError("Legacy sender bypass")
    except PermissionError:
        pass
    for adapter in n.routes.values():
        try:
            adapter.send(None,None,None)
            raise AssertionError("Direct transport enabled")
        except PermissionError:
            pass
    n.wa.status = 429
    row = n.source(uid)
    stop = multiprocessing.get_context("spawn").Event()
    with spawn(run_notification_delivery,
               (worker_options(port,"notify_delivery","queue"),routes,None,None,stop),
               {"gateway":jobs_gateway._connection,"interval":.25}) as background:
        try:
            for _ in range(200):
                jobs = n.jobs(row)
                if jobs.get("WHATSAPP",{}).get("status")=="RETRY" and jobs.get("EMAIL",{}).get("status")=="SENT":
                    break
                assert background.is_alive()
                sleep(.05)
        finally:
            stop.set()
            background.join(4)
        assert background.exitcode==0
    jobs = n.jobs(row)
    assert jobs["EMAIL"]["status"]=="SENT" and jobs["WHATSAPP"]["status"]=="RETRY"
    n.make_retry_due(jobs["WHATSAPP"])
    n.wa.status = 200
    assert worker.tick(f.org)==1 and worker.tick(f.org)==0
    assert len(n.smtp.received)==1 and len(n.wa.calls)==2
    assert n.jobs(row)["WHATSAPP"]["status"]=="SENT"
    verifier_client,_ = start(f,run_notification_service,
        (worker_options(port,"notify_verify","challenge"),"notify_verify"),
        {"channels":{f.org:("EMAIL",)},"inbox":gateway._connection})
    verifier = verifier_client.call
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
    assert not f.observer.execute("SELECT 1 FROM lifecycle.admission WHERE NOT exited").fetchone()
    print("121 local SMTP, WhatsApp retry, destination challenge and legacy refusal passed",flush=True)
    from backend.notification_preferences import NotificationIdentity
    from backend.activation_crypto import create_password_hash, new_token
    password = new_token()
    subject = NotificationIdentity({"isolated": (f.org,uid,create_password_hash(password))},
        ActivationDatabase(partial(connect,port,"fa_step43_notify_preferences","identity"),
                           "notify_preferences",scalar=True))
    token_id = subject.identity("authenticate",account="isolated",password=password)["token"]
    assert subject.identity("resolve",token=token_id)["user"]==uid

    def fresh_gateway():
        import os
        SERVICE_LOGINS["fresh_gateway"] = "fa_step43_fresh_gateway"
        with patch.dict(os.environ,FACEACCESS_ISOLATED_EPOCHS=json.dumps({f.org:3})):
            watch, watcher = start(f,run_exit_monitor,(worker_options(port,"supervisor","lost"),))
            new, sender = start(f,run_gateway,(worker_options(port,"fresh_gateway","new"),
                watch._connection,custody._connection,{f.org:n.routes}),
                {"challenges":{f.org:(inbox.server_address[1],token)}})
        return new, sender, watcher

    # Existing reminder and security event sources must pass through the
    # same gateway. Seed only disposable, encrypted administrator contact.
    from notification_reminder_acceptance import plan, enable_reminders, seeded_term, term_jobs
    import secrets
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    enable_reminders(n,uid)
    term = seeded_term(n,uid,plan(n,"Drain reminder"),datetime.now(timezone.utc)+timedelta(hours=1))
    ref = f.key_ref.encode("ascii")
    nonce = secrets.token_bytes(12)
    envelope = bytes((1,len(ref)))+ref+nonce+AESGCM(f.key).encrypt(nonce,b"alert@example.invalid",
        f"FA_CONTACT_V1|{f.org}|{f.subject.user_id}|EMAIL|".encode("ascii")+ref)
    f.observer.execute("""UPDATE faceaccess.app_user SET email_encrypted=%s,email_verified_at=clock_timestamp()
        WHERE organization_id=%s AND user_id=%s""",(envelope,f.org,f.subject.user_id))
    f.observer.execute("""INSERT INTO faceaccess.notification_preference(organization_id,user_id,channel,event_type,
        is_enabled,opt_in_at,consent_revision,policy_version,updated_at) VALUES(%s,%s,'EMAIL','GATE_FAULT',
        true,clock_timestamp()-interval '2 days',1,'notifications-isolated-v1',clock_timestamp())""",
        (f.org,f.subject.user_id))
    f.observer.execute("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,event_id,
        event_type,severity,occurred_at) VALUES(%s,%s,gen_random_uuid(),'GATE_FAULT','WARNING',clock_timestamp())""",
        (f.org,point))
    assert worker.tick(f.org)==2 and worker.tick(f.org)==0
    assert term_jobs(n,term)[0]["status"]=="SENT" and len(n.smtp.received)==4

    from biometric_management_smoke import change
    changed = n.configure(2,("WHATSAPP",))
    fields2 = dict(fields,user=changed,session=uuid4().hex)
    proof2 = verifier("issue",**fields2)
    original_code = inbox.record["code"]
    profile = f.call("users/get",user_id=changed)
    change(f,"users/contact/write",user_id=changed,channel="EMAIL",value="changed@example.invalid",
           expected_updated_at=profile["updated_at"])
    assert verifier("confirm",**fields2,challenge_id=proof2["challenge_id"],code=original_code) is None
    pending_fields = dict(fields,user=n.configure(3,()),session=uuid4().hex)
    pending_code = verifier("issue",**pending_fields)
    delayed_code = inbox.record["code"]
    n.wa.status=429
    retry_source = n.source(changed)
    assert worker.tick(f.org)==1 and n.jobs(retry_source)["WHATSAPP"]["status"]=="RETRY"

    def interrupt_job():
        from threading import Event
        from backend.activation_crypto import VerificationUnavailable
        accepted,release = Event(),Event()
        def delay_response(_):
            accepted.set()
            release.wait(4)
            return "{}"
        n.wa.status=200
        source = n.source(uid)
        with patch.object(n.wa.RequestHandlerClass,"response_body",delay_response), ThreadPoolExecutor(1) as pool:
            future = pool.submit(worker.tick,f.org)
            try:
                assert accepted.wait(7)
                job_process.kill()
                job_process.join(3)
                assert job_process.exitcode is not None
                try:
                    future.result()
                    raise AssertionError("Uncertain job returned success")
                except VerificationUnavailable:
                    pass
            finally:
                release.set()
        assert n.jobs(source)["WHATSAPP"]["last_error_code"]=="HANDOFF_STARTED"
        upcoming = seeded_term(n,uid,plan(n,"Deferred reminder"),datetime.now(timezone.utc)+timedelta(hours=2))
        f.observer.execute("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,event_id,
            event_type,severity,occurred_at) VALUES(%s,%s,gen_random_uuid(),'GATE_FAULT','WARNING',clock_timestamp())""",
            (f.org,point))
        n.generate()
        assert term_jobs(n,upcoming)[0]["status"]=="PENDING"
        def alert_count(status):
            return f.observer.execute("""SELECT count(*) n FROM faceaccess.notification
                WHERE organization_id=%s AND event_type='GATE_FAULT' AND status=%s""",
                (f.org,status)).fetchone()["n"]
        assert alert_count("PENDING")==1
        sent = len(n.smtp.received)
        def settled():
            assert n.jobs(source)["WHATSAPP"]["last_error_code"]=="OUTCOME_UNKNOWN"
            assert term_jobs(n,upcoming)[0]["status"]=="CANCELLED" and alert_count("CANCELLED")==1
            assert n.jobs(retry_source)["WHATSAPP"]["status"]=="CANCELLED"
            try:
                assert verifier("confirm",**pending_fields,challenge_id=pending_code["challenge_id"],
                                code=delayed_code) is None
            except VerificationUnavailable:
                pass
            assert len(n.wa.calls)==5 and len(n.smtp.received)==sent
            print("121 stale destination, held confirmation and queued retry, reminder and fault cancellation passed",flush=True)
        return settled

    def late_receipt():
        delivered = dict(event,event="provider:"+uuid4().hex+uuid4().hex,status="DELIVERED")
        assert n.receipts.call("receipt",org=f.org,**dict(delivered,message="wrong")) is None
        assert n.receipts.call("receipt",org=f.org,**delivered)=={"recorded":True}
        assert n.receipts.call("receipt",org=f.org,**delivered)=={"recorded":False}
        assert n.jobs(lost)["WHATSAPP"]["status"]=="DELIVERED"
        assert len(n.wa.calls)==5
    return interrupt_job, late_receipt, gateway, process, monitor, observer, settlement, inbox, uid, subject, token_id, fresh_gateway


def pending_capture(s, port):
    """Obtain actual one-use subject evidence, pausing before capture."""
    from backend.activation_crypto import create_password_hash, new_token
    from backend.facial_enrollment import EnrollmentSubjectProvider
    from backend.initial_admin_activation import ActivationDatabase
    from functools import partial

    def worker(name, role):
        return ActivationDatabase(partial(connect,port,"fa_step43_"+name,"enroll_121"),role,scalar=True)
    issuer = worker("face_enrollment_evidence","face_enrollment_evidence")
    phrase = new_token()
    subject = EnrollmentSubjectProvider({"visitor":(s.f.org,s.uid,create_password_hash(phrase))},issuer)
    token = subject.control("authenticate",account="visitor",password=phrase)["token"]
    scope = dict(token=token,action="enroll",consent_id=s.consent)
    view = subject.control("view",**scope)
    grant = subject.control("confirm",**scope,challenge=view["challenge"],confirmed=True)
    live = subject.resolve("resolve",**scope,**grant)
    args = (s.f.org,s.uid,UUID(live["session"]),s.consent,UUID(grant["request_id"]),UUID(grant["evidence_id"]))
    assert worker("face_enrollment","face_enrollment").call("preflight_facial_enrollment",*args)=={"eligible":True}

    def stale():
        try:
            subject.resolve("resolve",**scope,**grant)
            raise AssertionError("Stale subject session")
        except (PermissionError, InsufficientPrivilege):
            pass
        assert worker("fresh_capture","face_enrollment").call("preflight_facial_enrollment",*args) is None
    return stale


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
    with fixture(port, admin, before_workers=install, history=True) as s:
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
        verify_catalog(db)
        rights(client)
        queue_login = client("notify_delivery")
        queue_contract(queue_login,org,True)
        reuse = client("reader")
        try:
            with reuse.transaction():
                reuse.execute("SELECT lifecycle.pin(%s,1)",(org,))
                reuse.execute("SELECT lifecycle.pin(%s,1)",(other,))
                raise AssertionError("Transaction tenant substitution")
        except InsufficientPrivilege:
            pass
        assert reuse.execute("SELECT lifecycle.pin(%s,1)",(other,)).fetchone()["pin"]==1
        assert reuse.execute("SELECT lifecycle.pin(%s,1)",(org,)).fetchone()["pin"]==1
        f.now[0]+=300
        operator = f.operators[0]
        receptionist, cookie = f.request("login", dict(organization=org, username=operator.username,
            password=operator.password,code=operator.otp.now()),operator=True,status=200)
        assert not cookie
        now = datetime.now(timezone.utc)
        window = dict(organization=org,from_at=(now-timedelta(hours=1)).isoformat(),to_at=now.isoformat())
        def desk(status):
            f.now[0]+=300
            return f.request("access-history/list",window,operator=True,status=status,
                             token=receptionist["access_token"])[0]
        desk(200)
        f.now[0]+=300
        sibling,_ = f.request("login",dict(organization=other,username="admin",password=f.phrase,
                                            code=f.second_otp.now()),status=200)
        f.now[0]+=300
        rotated, refresh = f.request("refresh",dict(organization=org),cookie=f.refresh,status=200)
        assert refresh != f.refresh and rotated["access_token"]
        direct(s)
        password_result(s,"GRANTED")
        face_result(s,"GRANTED")
        from terminal_password_smoke import enroll_terminal, start_terminal
        from administrator_login_smoke import observed_worker, start_worker
        from backend.activation_runtime import PrivateClient
        from backend.recognition_pipeline import isolated_recognition
        from tests.vision.synthetic_faces import challenge_frames
        from functools import partial
        from types import SimpleNamespace

        controller = enroll_terminal(f,s.certs,s.origin,s.point,"GATE_CONTROLLER")
        assert db.execute("SELECT count(*) n FROM faceaccess.gate_command WHERE organization_id=%s",
                          (org,)).fetchone()["n"]==0
        automatic = SimpleNamespace(**vars(s))
        automatic.pipeline = f.stack.enter_context(isolated_recognition(s.models,challenge_frames(),
            simulated_commands=True,**s.recognition_options))
        simulated_worker,_ = start_worker(f.stack,port,"access_decision",f.limiter,
                                         entry=partial(observed_worker,simulated_commands=True))
        _,automatic.origin,*_ = start_terminal(f,port,certs=s.certs,access_decision=PrivateClient(simulated_worker),
                                               facial_recognition=automatic.pipeline)
        password_result(automatic,"GRANTED")
        face_result(automatic,"GRANTED")
        def automatic_commands(state):
            actual = db.execute("""SELECT a.authentication_method FROM faceaccess.gate_command g
                JOIN faceaccess.access_log a USING(organization_id,access_log_id)
                WHERE g.organization_id=%s AND g.source='AUTOMATIC' AND g.command_type='OPEN'
                AND g.device_id=%s AND g.status=%s ORDER BY a.authentication_method::text""",
                (org,controller.id,state)).fetchall()
            assert [r["authentication_method"] for r in actual]==["FACE","PASSWORD"]
        automatic_commands("PENDING")
        assert f.call("users/list")["users"]
        print("121 login, permissions, scoped privileges, subject enrollment, password and face passed",flush=True)
        manual = ManualFixture(f, port, admin)
        interrupt_job, late_receipt, gateway, process, monitor, observer, settlement, inbox, uid, identity, token, fresh_gateway = transport(f,port,manual.point)
        first = pair(1)
        from biometric_management_smoke import change
        pending = change(f,"devices/register",201,access_point_id=manual.point,device_type="TERMINAL",
                         name="Pending enrollment")
        _,pending_fp = s.certs.client(org,pending["device_id"])
        pending_grant = change(f,"devices/authorize-enrollment",201,device_id=pending["device_id"],
               expected_revision=pending["revision"],fingerprint=pending_fp)
        assert not platform.change(*pair(1,"delete"))
        assert not platform.change(*pair(1,lifetime=0))
        assert not platform.change(first[0],first[2],first[1])
        from gate_outcome_acceptance import harness_simulation
        from backend.lifecycle_authority import pin
        advance, model = harness_simulation(port,manual.controller)
        def acknowledge(safe):
            _,routine,args = manual.ack_call(safe)
            with client("manual_gate_simulator") as ack, ack.transaction():
                from activation_concurrency import api
                pin(ack,org)
                assert api(ack,routine,args)[routine]=="ACKNOWLEDGED"
        def wait_for_platform():
            for _ in range(70):
                if db.execute("SELECT pg_backend_pid()=ANY(pg_blocking_pids(%s)) waiting",
                              (platform.db.info.backend_pid,)).fetchone()["waiting"]:
                    return
                sleep(.004)
            raise AssertionError("Missing transition lock wait")

        # The signature is current at submission and expires behind a real lock.
        sleep((.80-time()%1)%1)
        expiring = pair(1,lifetime=1)
        with ThreadPoolExecutor(1) as pool:
            with db.transaction():
                db.execute("SELECT pg_advisory_xact_lock(%s)",(org,))
                blocked = pool.submit(platform.change,*expiring)
                wait_for_platform()
                until = jwt.decode(expiring[1], keys[0].public_key(), algorithms=["EdDSA"],
                                   audience="platform-lifecycle")["exp"]
                sleep(max(0,until-time()+.015))
            assert not blocked.result() and platform.status(expiring[0]) is None

        for operation in ("STOP","CLOSE"):
            safe = manual.http(manual.request(operation))
            assert not platform.change(*first)
            assert manual.command(safe)["status"]=="PENDING"
            acknowledge(safe)
            assert not platform.change(*first)
            model.obstacle(False)
            started, events=model.begin(UUID(safe["command_id"]))
            assert started
            assert model.record(events[0] if events else advance())=="COMPLETED"
        moving = manual.http(manual.request())
        acknowledge(moving)
        assert model.begin(UUID(moving["command_id"]))[0]
        assert not platform.change(*first)
        assert model.record(advance())=="COMPLETED"
        print("121 expiry behind lock and active movement deferral passed",flush=True)

        def discard_reply(result, request, expected):
            # Simulate a reply lost after the worker committed. A replacement
            # worker gets only the original request. No transition is retried.
            from dataclasses import replace
            from multiprocessing import Pipe
            from backend.activation_runtime import send
            receiver, sender = Pipe(duplex=False)
            receiver.close()
            with sender:
                try:
                    send(sender,{"committed":result})
                    raise AssertionError("Reply unexpectedly delivered")
                except OSError:
                    pass
            recovery = Platform(client("transition"), *(k.public_key() for k in keys))
            assert recovery.status(request)==expected
            assert recovery.status(replace(request,organization=other)) is None
            assert recovery.status(replace(request,request_id=uuid4())) is None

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
        from backend.activation_crypto import VerificationUnavailable
        from backend.activation_crypto import new_token
        inbox.accepted, inbox.release = Event(), Event()
        settled_job = interrupt_job()
        attempt = uuid4()
        def race_challenge():
            try:
                gateway.call("challenge",org=org,epoch=1,attempt=str(attempt),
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
        captured, resume = Event(), Event()
        real_authorize = s.pipeline._authorize
        def pause_result(*args, **kwargs):
            captured.set()
            assert resume.wait(3)
            return real_authorize(*args,**kwargs)
        # Queue real restricted consumers on either side of the lifecycle lock.
        # Observe each distinct backend before admitting the next contender.
        from backend.administrator_workers import refresh_digest
        from backend.device_management_worker import enrollment_digest
        from activation_concurrency import api
        # Establish SCRAM connections outside the 500 ms transition window.
        connections = {(role,late):client(role) for role,late in (
            ("login_session",False),("login_session",True),("device_identity",False),
            ("device_identity",True),("access_decision",False),("gate_outcome",True))}
        def queue(pool, role, routine, args, *, denied=False):
            conn = connections[role,denied]
            pid = conn.info.backend_pid
            def invoke():
                try:
                    with conn.transaction():
                        pin(conn,org)
                        value = api(conn,routine,args)[routine]
                    assert not denied, routine
                    return value
                except InsufficientPrivilege:
                    assert denied, routine
                    return "denied"
            pending_call = pool.submit(invoke)
            for _ in range(80):
                if db.execute("""SELECT 1 FROM pg_locks WHERE pid=%s AND locktype='advisory' AND NOT granted""",
                              (pid,)).fetchone():
                    return pending_call
                if pending_call.done():
                    pending_call.result()
                sleep(.003)
            raise AssertionError("No registered waiter for "+routine)

        def enroll_args(device,fp,authorization):
            return (org,device["device_id"],bytes.fromhex(fp),datetime.now(timezone.utc)+timedelta(minutes=1),
                    enrollment_digest(authorization["enrollment_secret"]))

        f.now[0] += 300
        staged = f.clients["password"].call("password",org=org,username="admin",password=f.phrase)
        assert UUID(staged).int
        check_capture = pending_capture(s,port)
        early = change(f,"devices/register",201,access_point_id=manual.point,device_type="TERMINAL",
                       name="Concurrent enrollment")
        _,early_fp = s.certs.client(org,early["device_id"])
        early_grant = change(f,"devices/authorize-enrollment",201,device_id=early["device_id"],
                             expected_revision=early["revision"],fingerprint=early_fp)
        replacement = new_token()
        before = proof(s)
        credentials = (org,s.terminal.id,bytes.fromhex(s.terminal.fingerprint),datetime.fromisoformat(s.terminal.until))
        before_args = (*credentials,UUID(before["attempt_id"]),UUID(before["request_id"]))
        # For each first-committer, hold its successful operation while the
        # platform waits. A real pending STOP defers revocation until completion.
        guard = manual.http(manual.request("STOP"))
        with ThreadPoolExecutor(1) as pool:
            for role, routine, args in (
                ("login_session","admin_session_action",("refresh",org,None,None,
                 refresh_digest(org,refresh.partition("=")[2]),refresh_digest(org,replacement))),
                ("device_identity","enroll_device",enroll_args(early,early_fp,early_grant)),
                ("access_decision","authorize_terminal_access",before_args),
            ):
                conn = connections[role,False]
                with conn.transaction():
                    pin(conn,org)
                    value = api(conn,routine,args)[routine]
                    assert value and (role!="access_decision" or value["result"]=="GRANTED"), routine
                    blocked = pool.submit(platform.change,*first)
                    for _ in range(70):
                        if db.execute("SELECT %s=ANY(pg_blocking_pids(%s)) waiting",
                                      (conn.info.backend_pid,platform.db.info.backend_pid)).fetchone()["waiting"]:
                            break
                        sleep(.004)
                    else:
                        raise AssertionError("Missing mutation-first wait")
                assert not blocked.result()
        acknowledge(guard)
        ok, events = model.begin(UUID(guard["command_id"]))
        assert ok and model.record(events[0])=="COMPLETED"
        from terminal_password_smoke import enroll_terminal
        from http.client import HTTPSConnection
        from urllib.parse import urlsplit
        endpoint = urlsplit(s.origin)
        sockets = []
        for peer in (s.terminal,s.camera,controller):
            connection = HTTPSConnection(endpoint.hostname,endpoint.port,context=peer.context,timeout=2)
            f.stack.callback(connection.close)
            connection.connect()
            assert connection.sock.version()=="TLSv1.3"
            sockets.append((connection,connection.sock))

        def probe_channels(active):
            for connection, original in sockets:
                connection.request("POST","/device/identity",b"{}",{"Content-Type":"application/json"})
                response = connection.getresponse()
                response.read()
                assert connection.sock is original and original.fileno()>=0
                assert response.status in ((200,) if active else (403,503)),response.status
        probe_channels(True)
        accepted_open = manual.http(manual.request())
        acknowledge(accepted_open)
        opened = manual.http(manual.request())
        with ThreadPoolExecutor(10) as pool, patch.object(s.pipeline,"_authorize",pause_result):
            delayed = pool.submit(face,s,uuid4(),503)
            assert captured.wait(4)
            with db.transaction():
                db.execute("SELECT pg_advisory_xact_lock(%s)",(org,))
                blocked = pool.submit(platform.change,*first)
                wait_for_platform()
                stale_rotation = queue(pool,"login_session","admin_session_action",("refresh",org,None,None,
                                       refresh_digest(org,replacement),refresh_digest(org,new_token())),denied=True)
                stale_issue = queue(pool,"device_identity","enroll_device",
                                    enroll_args(pending,pending_fp,pending_grant),denied=True)
                stale_start = queue(pool,"gate_outcome","start_gate_simulation",
                                    (*model._peer,UUID(accepted_open["command_id"]),uuid4()),denied=True)
                assert client_reader.execute("SELECT lifecycle.pin(%s,1)",(other,)).fetchone()["pin"]==1
                waiting = pool.submit(authorize,s,stale,503)
                for _ in range(50):
                    if db.execute("""SELECT 1 FROM pg_locks WHERE locktype='advisory'
                        AND NOT granted AND pid<>%s AND pg_backend_pid()=ANY(pg_blocking_pids(pid))
                        GROUP BY locktype HAVING count(*)>=4""",
                        (platform.db.info.backend_pid,)).fetchone():
                        break
                    sleep(.005)
                else:
                    raise AssertionError("Missing authorization lock wait")
            resume.set()
            discard_reply(blocked.result(),first[0],"DRAINING")
            delayed.result()
            waiting.result()
            assert all(job.result()=="denied" for job in (stale_rotation,stale_issue,stale_start))
            print("121 observed both orders for refresh, device enrollment and password decision, stale start denied",flush=True)
        assert db.execute("""SELECT 1 FROM faceaccess_auth_internal.device_enrollment WHERE organization_id=%s
            AND device_id=%s AND state='CANCELLED' AND digest IS NULL""",(org,pending["device_id"])).fetchone()
        f.now[0]+=300
        f.request("probe",dict(organization=other),token=sibling["access_token"],status=204)
        assert desk(503)=={"status":"denied"}
        f.now[0]+=300
        f.request("refresh",dict(organization=org),cookie=refresh,status=503)
        try:
            identity.identity("resolve",token=token)
            raise AssertionError("Stale preference identity")
        except InsufficientPrivilege:
            pass
        assert not model.begin(UUID(accepted_open["command_id"]))[0]
        assert manual.command(accepted_open)["status"]=="ACKNOWLEDGED"
        probe_channels(False)
        assert platform.status(first[0]) == "DRAINING"
        assert manual.command(opened)["status"] == "CANCELLED"
        for operation in ("OPEN","STOP","CLOSE"):
            manual.http(manual.request(operation),status=503)
        assert not platform.change(*first,finish=True)
        gw = client("gateway")
        # A lost provider response is reconciled through the monitor and
        # the dedicated gateway endpoint. No SQL observer may force closure.
        assert not platform.change(*pair(1, original=first[0], lifetime=39), finish=True)
        with audit_failure(db, "org121_suspended"):
            try:
                platform.drain(*first,observer)
                raise AssertionError("Suspension should have rolled back")
            except RaiseException:
                pass
        assert db.execute("""SELECT 1 FROM lifecycle.admission WHERE org=%s AND incarnation=%s
            AND outcome='UNKNOWN' AND exited""",(org,live)).fetchone()
        assert not monitor.call("exited",org=org,incarnation=str(live))
        print("121 gateway loss after acceptance blocked suspension until durable quarantine and witnessed exit",flush=True)
        assert platform.status(first[0])=="DRAINING"
        discard_reply(platform.drain(*first,observer),first[0],"SUSPENDED")
        assert platform.status(first[0]) == "SUSPENDED"
        probe_channels(False)
        settled_job()
        late_receipt()
        queue_contract(queue_login,org,False)
        queue_contract(queue_login,other,True)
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
        with ThreadPoolExecutor(2) as pool:
            with db.transaction():
                db.execute("SELECT pg_advisory_xact_lock(%s)",(org,))
                restored = pool.submit(platform.change,*reactivation)
                wait_for_platform()
                delayed_device = queue(pool,"device_identity","verify_device",credentials,denied=True)
            discard_reply(restored.result(),reactivation[0],"ACTIVE")
            assert delayed_device.result()=="denied"
        probe_channels(False)
        print("121 same terminal, camera and controller TLS sockets denied through reactivation",flush=True)
        f.now[0] += 300
        f.request("probe",dict(organization=org),token=rotated["access_token"],status=503)
        try:
            assert f.clients["mfa"].call("totp",org=org,attempt=staged,code=f.otp.now()) is None
        except VerificationUnavailable:
            pass
        assert f.clients["mfa"].call("totp",org=org,attempt=staged,code=f.otp.now()) is None
        assert platform.status(reactivation[0])=="ACTIVE"
        automatic_commands("CANCELLED")
        authorize(automatic,stale,503)
        face(automatic,uuid4(),503)
        assert not platform.change(*reactivation)
        authorize(s,stale,503)
        face(s,uuid4(),503)
        assert db.execute("SELECT count(*) n FROM faceaccess.access_log WHERE organization_id=%s AND device_id IS NOT NULL",(org,)).fetchone()["n"]==5
        assert client("reader").execute("SELECT lifecycle.pin(%s,1)",(other,)).fetchone()["pin"] == 1
        assert not db.execute("SELECT 1 FROM faceaccess.auth_session WHERE organization_id=%s AND revoked_at IS NULL",(org,)).fetchone()
        assert not db.execute("SELECT 1 FROM faceaccess.auth_refresh_token WHERE organization_id=%s AND revoked_at IS NULL",(org,)).fetchone()
        # A new revision-aware consumer must reject an old proof independently
        # of the stale worker rejection above.
        from backend import lifecycle_authority
        from backend.initial_admin_activation import ActivationDatabase
        from functools import partial
        from activation_runtime_integration import change_db
        try:
            client_reader.execute("SELECT lifecycle.pin(%s,3)",(org,))
            raise AssertionError("Old principal guessed a new generation")
        except InsufficientPrivilege:
            pass
        assert db.execute("""INSERT INTO lifecycle.worker_generation
            SELECT s.org,r.oid,s.revision FROM lifecycle.state s CROSS JOIN pg_roles r
            WHERE s.org=%s AND s.phase='ACTIVE' AND starts_with(r.rolname,'fa_step43_fresh_')
              AND r.rolcanlogin""",(org,)).rowcount==4
        with patch.dict(lifecycle_authority._COHORT,{org:3}):
            check_capture()
            fresh = ActivationDatabase(partial(connect,port,"fa_step43_fresh_access","new_cohort"),
                                       "access_decision",scalar=True)
            assert fresh.call("authorize_terminal_access",org,s.terminal.id,bytes.fromhex(s.terminal.fingerprint),
                              datetime.fromisoformat(s.terminal.until),UUID(stale["attempt_id"]),uuid4()) is None
            device = ActivationDatabase(partial(connect,port,"fa_step43_fresh_device","fresh_device"),
                                        "device_identity",scalar=True)
            assert device.call("verify_device",org,s.terminal.id,bytes.fromhex(s.terminal.fingerprint),
                               datetime.fromisoformat(s.terminal.until))
        # The suspended backfill tenant can only be deleted with its own approvals.
        suspended = db.execute("SELECT org FROM lifecycle.state WHERE phase='SUSPENDED'").fetchone()["org"]
        deletion = pair(1,"delete",Change(suspended,"delete","1","tenant_closed",uuid4()))
        rollback("deleted",deletion)
        discard_reply(platform.change(*deletion),deletion[0],"DELETED")
        assert not platform.change(*deletion)
        assert not platform.change(*pair(2,"reactivate",Change(suspended,"reactivate","2","hold_cleared",uuid4())))
        assert db.execute("SELECT deleted_at IS NOT NULL gone FROM faceaccess.organization WHERE organization_id=%s",
                          (suspended,)).fetchone()["gone"]
        print("121 terminal deletion, rollback, replay and reactivation denial passed",flush=True)
        # Lose both independent handles after acceptance. Even an authenticated
        # UNKNOWN outcome cannot substitute for an observed process-tree exit.
        channel, sender, watcher = fresh_gateway()
        lost_id = uuid4()
        inbox.accepted.clear()
        inbox.release.clear()
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(channel.call,"challenge",org=org,epoch=3,attempt=str(lost_id),
                                 user=uid,channel="EMAIL",until=(datetime.now(timezone.utc)+timedelta(minutes=1)).isoformat(),
                                 code=new_token())
            assert inbox.accepted.wait(7)
            for process_to_stop in (watcher,sender):
                process_to_stop.kill()
                process_to_stop.join(3)
                assert process_to_stop.exitcode is not None
            inbox.release.set()
            try:
                future.result()
                raise AssertionError("Uncertain challenge reported successful")
            except VerificationUnavailable:
                pass
        orphan = db.execute("SELECT incarnation FROM lifecycle.admission WHERE attempt=%s AND org=%s AND NOT exited",
                            (lost_id,org)).fetchone()["incarnation"]
        assert settlement.call("unknown",org=org,attempt=str(lost_id),incarnation=str(orphan),job=None)
        again = pair(3)
        start = monotonic()
        assert platform.change(*again)
        attempts = []
        def lost_handle(tenant, *, terminate, deadline):
            assert tenant == org
            if terminate:
                attempts.append(monotonic()-start)
                # Stall beyond the deadline without holding any database authority.
                sleep(6)
        assert not platform.drain(*again,lost_handle)
        duration = monotonic()-start
        assert len(attempts)==1 and 10 <= attempts[0] < 11 and 15 <= duration < 15.6
        assert platform.status(again[0])=="DRAINING"
        print(f"121 missing exit proof pending in {duration:.3f}s, termination request at {attempts[0]:.3f}s",flush=True)
        pg_bin = db.execute("SELECT setting FROM pg_config WHERE name='BINDIR'").fetchone()["setting"]
        def offline():
            model.emergency_egress()
            model.obstacle(False)
            model.passage()
            assert model.state=="CLOSING"
            model.obstacle(True)
            assert model.state=="STOPPED"
            model.emergency_egress()
            model.obstacle(False)
            model.passage()
            advance()
            assert model.state=="CLOSED"
            model.emergency_egress()
            assert model.state=="OPEN"
        change_db(port,admin,pg_bin,f.directory,offline)
        db = f.stack.enter_context(connect(port,admin,"check_restart",autocommit=True))
        f.observer = db
        platform = Platform(client("transition"), *(k.public_key() for k in keys))
        assert platform.status(again[0])=="DRAINING" and not platform.change(*again,finish=True)
        assert client("reader").execute("SELECT lifecycle.pin(%s,1)",(other,)).fetchone()["pin"]==1
        retry = pair(4)
        assert platform.change(*retry) and not platform.change(*retry,finish=True)
        assert not monitor.call("exited",org=org,incarnation=str(orphan))
        # Drive the real draining worker against the unresolved database row
        # at both limits, separately from the elapsed-time trial.
        end = platform.deadlines[org,retry[0].request_id]
        offsets = iter((-5.001,-5,-4.999,-.001,0))
        instant = [end+next(offsets)]
        observed = []
        def progress(_):
            instant[0] = end + next(offsets)
        def callback(tenant,*,terminate,deadline):
            assert tenant==org
            observed.append(terminate)
        with patch("backend.lifecycle_platform.monotonic",lambda:instant[0]), patch("backend.lifecycle_platform.sleep",progress):
            assert not platform.drain(*pair(4,original=retry[0],lifetime=35),callback)
            assert not observed
            assert not platform.drain(*retry,callback)
            assert observed==[False,True,False,False]
            for t in (end,end+.001):
                instant[0]=t
                assert not platform.change(*retry,finish=True)
                assert not platform.drain(*retry,callback)
            assert observed==[False,True,False,False]
        print("121 signed drain binding and 10/15 second boundaries passed",flush=True)
        # Roll back the unresolved synthetic interruption scenario only by
        # ending the disposable cluster. Terminal deletion is tested separately.
        print("121 restart preserved the missing-handle fence and offline safety",flush=True)
        assert db.execute("SELECT count(*) n FROM faceaccess.audit_log WHERE organization_id=%s AND starts_with(action,'org121_')",
                          (org,)).fetchone()["n"] == 5
        print("121 passed platform transitions, stale requests, pending OPEN, sibling and session revocation", flush=True)


if __name__ == "__main__":
    port, admin = int(sys.argv[1]), sys.argv[2]
    verify_target_environment(port)
    authority(port, admin)
    verify_application(port, admin)
