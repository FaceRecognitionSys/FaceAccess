"""Disposable role boundaries and revision races. Never installed by migrations."""
from concurrent.futures import ThreadPoolExecutor
from cryptography.exceptions import InvalidSignature
from datetime import datetime, timedelta, timezone
from pathlib import Path
from multiprocessing import get_context
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from backend.lifecycle_barrier import Sender
from time import sleep
from uuid import uuid4

from psycopg.errors import InsufficientPrivilege
from activation_concurrency import connect
from notification_provider_workflow_acceptance import NotificationFixture


def _supervise(control, endpoint):
    with endpoint, control:
        endpoint.send("submit")
        if endpoint.recv()=="ACCEPTED":
            control.send("ready")
            control.recv()


def initialize(db, org, other):
    # Under harness quiescence. Never mint tickets from pre-existing credentials.
    backfill = """INSERT INTO isolated121.lifecycle(org,revision,phase)
        SELECT organization_id,1,CASE WHEN deleted_at IS NOT NULL THEN 'DELETED'
          WHEN is_active THEN 'ACTIVE' ELSE 'SUSPENDED' END FROM faceaccess.organization
        WHERE organization_id IN (%s,%s) ON CONFLICT DO NOTHING"""
    with db.transaction(force_rollback=True):
        db.execute(backfill,(org,other))
    assert not db.execute("SELECT 1 FROM isolated121.lifecycle").fetchone()
    with db.transaction():
        db.execute("LOCK TABLE faceaccess.organization IN SHARE MODE")
        assert db.execute(backfill,(org,other)).rowcount == 2
        assert db.execute(backfill,(org,other)).rowcount == 0
        db.execute(Path(__file__).with_suffix(".sql").read_text())


def exercise(f, port, point):
    org, db = f.org, f.observer
    clients = {}
    for role, allowed in dict(issuer={"issue"}, gateway={"handoff","consume","challenge"},
                              supervisor={"exited"},receipt={"receipt"}).items():
        connection = f.stack.enter_context(connect(port,"fa_step43_isolated121_"+role,role,autocommit=True))
        clients[role] = connection
        rights = connection.execute("""SELECT proname FROM pg_proc WHERE pronamespace='isolated121'::regnamespace
            AND has_function_privilege(oid,'EXECUTE')""").fetchall()
        assert {row["proname"] for row in rights} == allowed
        assert not connection.execute("""SELECT 1 FROM pg_class WHERE relnamespace='isolated121'::regnamespace
            AND relkind='r' AND (NOT relforcerowsecurity OR has_table_privilege(oid,'SELECT,INSERT,UPDATE,DELETE'))""").fetchone()
        assert not connection.execute("SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)").fetchone()

    def call(role, name, *args):
        query = f"SELECT isolated121.{name}("+",".join(["%s"]*len(args))+") AS ok"
        return clients[role].execute(query,args).fetchone()["ok"]

    def mint(purpose):
        ticket = uuid4()
        until = datetime.now(timezone.utc)+timedelta(minutes=4)
        assert call("issuer","issue",org,1,purpose,ticket,until)
        assert not call("issuer","issue",org,1,purpose,ticket,until)
        return ticket

    def consume(purpose, ticket, tenant=org):
        return call("gateway","consume",tenant,1,purpose,ticket)

    purposes = "administrator operator subject refresh activation enrollment verification device password face job open".split()
    stale = {p:mint(p) for p in purposes}
    for purpose in purposes:
        ticket = mint(purpose)
        assert not consume(purpose,ticket,f.foreign.organization_id)
        assert not consume("wrong",ticket)
        assert consume(purpose,ticket) and not consume(purpose,ticket)

    fixture = NotificationFixture(f,port,point)
    uid = fixture.configure(1,("EMAIL","WHATSAPP"))
    digest = db.execute("""SELECT encode(sha256(email_encrypted),'hex') AS digest
        FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s""",(org,uid)).fetchone()["digest"]
    challenge = mint(f"verify:{uid}:EMAIL:{digest}")
    ctx = get_context("spawn")
    worker = Sender(ctx)
    incarnation, correlation = worker.incarnation,uuid4()
    def admit(channel):
        return call("gateway","challenge",org,1,challenge,uid,channel,incarnation,correlation)
    assert not admit("WHATSAPP") and admit("EMAIL") and not admit("EMAIL")

    # Kill a separate supervisor with an outstanding, admitted recording pipe.
    # Loss of a control channel cannot clear an admission. Only the independent
    # custodian with the process handle may attest termination.
    remote, local = ctx.Pipe()
    supervisor = ctx.Process(target=_supervise,args=(remote,worker.parent))
    worker.process.start()
    worker.child.close()
    supervisor.start()
    remote.close()
    worker.parent.close()
    try:
        assert local.poll(8) and local.recv()=="ready"
        supervisor.kill()
        supervisor.join(5)
        assert supervisor.exitcode is not None
        assert not call("receipt","receipt",org,challenge,challenge,correlation)
        worker.process.join(5)
        assert worker.process.exitcode is not None
    finally:
        for proc in (worker.process,supervisor):
            if proc.is_alive():
                proc.kill()
                proc.join(3)
        local.close()
    assert call("supervisor","exited",org,incarnation)
    assert not call("supervisor","exited",org,incarnation)
    fixture.source(uid)
    fixture.generate()
    for index in range(2):
        claim = uuid4()
        job = fixture.call("claim_notification",claim)["notification_id"]
        q = mint(f"job:{job}:{claim}")
        incarnation = uuid4()
        args = org,1,q,job,claim,incarnation,uuid4()
        if index == 0:
            # Locked current verification is required even with a previously valid claim.
            db.execute("""UPDATE faceaccess.app_user SET email_verified_at=NULL, phone_verified_at=NULL
                WHERE organization_id=%s AND user_id=%s""",(org,uid))
            assert not call("gateway","handoff",*args)
            db.execute("""UPDATE faceaccess.app_user SET email_verified_at=now(), phone_verified_at=now()
                WHERE organization_id=%s AND user_id=%s""",(org,uid))
            continue
        try:
            call("gateway","handoff",org,1,uuid4(),*args[3:])
            raise AssertionError("Unbound ticket")
        except InsufficientPrivilege:
            pass
        # One inherited recording endpoint. The queue and issuer have no handle.
        child = Sender(get_context("spawn"))
        args = (*args[:5],child.incarnation,args[-1])
        assert call("gateway","handoff",*args) and not call("gateway","handoff",*args)
        child.process.start()
        child.child.close()
        try:
            child.parent.send("submit")
            assert child.parent.poll(5)
        finally:
            child.process.kill()
            child.process.join(5)
        assert child.poll() and child.closed and child.outcome=="UNKNOWN"
        assert not call("receipt","receipt",org,q,claim,args[-1])
        assert call("supervisor","exited",org,args[-2])
        assert not call("receipt","receipt",org,q,claim,uuid4())
        signer = Ed25519PrivateKey.generate()
        payload = f"fixture:accepted:{org}:{q}:{claim}:{args[-1]}".encode()
        signature = signer.sign(payload)
        def confirm(receipt):
            try:
                signer.public_key().verify(receipt,payload)
            except InvalidSignature:
                return False
            return call("receipt","receipt",org,q,claim,args[-1])
        assert not confirm(signature[:-1]) and confirm(signature) and not confirm(signature)

    def race(transition):
        with ThreadPoolExecutor(1) as pool:
            with db.transaction():
                db.execute("SELECT pg_advisory_xact_lock(%s)",(org,))
                future = pool.submit(consume,"open",stale["open"])
                for _ in range(100):
                    if db.execute("SELECT pg_backend_pid()=ANY(pg_blocking_pids(%s)) AS waiting",
                                  (clients["gateway"].info.backend_pid,)).fetchone()["waiting"]:
                        break
                    sleep(.01)
                else:
                    raise AssertionError("Missing lock wait")
                assert transition()
            assert not future.result(3)

    def verify():
        clients["gateway"] = f.stack.enter_context(connect(port,"fa_step43_isolated121_gateway","renew",autocommit=True))
        for purpose,ticket in stale.items():
            assert not consume(purpose,ticket)
        print("121 recovery restricted identities, live admission and 12 delayed ticket classes passed",flush=True)
    return race,verify
