"""Step 121 supervised recording sink. No application grants or live lifecycle routes."""
from multiprocessing import get_context
from time import monotonic, time
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg.errors import RaiseException

from activation_runtime_integration import change_db
from activation_concurrency import connect
from administrator_login_acceptance import audit_failure
from backend.lifecycle_barrier import Barrier, Sender
from recovery121 import initialize, exercise
from backend.platform_approval import Change
from gate_outcome_acceptance import harness_simulation
from manual_gate_acceptance import ManualFixture
from user_management_api_smoke import api_fixture


def verify_barrier(port, admin):
    with api_fixture(port, admin, facilities=True, devices=True, manual_gate=True) as f:
        db, org, other = f.observer, f.org, f.foreign.organization_id
        actor, reviewer = uuid4(), uuid4()
        keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        gateway = Barrier(db, *(key.public_key() for key in keys))
        db.execute("""CREATE SCHEMA isolated121;
            CREATE TABLE isolated121.lifecycle(org bigint PRIMARY KEY, revision bigint NOT NULL,
                phase text NOT NULL, pending uuid, deadline timestamptz);
            CREATE TABLE isolated121.approval(org bigint, request uuid, actor uuid NOT NULL, reviewer uuid NOT NULL,
                consumed boolean NOT NULL, binding bytea NOT NULL, PRIMARY KEY(org,request), CHECK(actor<>reviewer));
            CREATE TABLE isolated121.queue(org bigint,revision bigint NOT NULL,job uuid,correlation uuid NOT NULL,
                approved boolean NOT NULL,verified boolean NOT NULL,opted_in boolean NOT NULL,
                valid_until timestamptz NOT NULL,cancelled boolean NOT NULL DEFAULT false,PRIMARY KEY(org,job));
            CREATE TABLE isolated121.admission(org bigint,revision bigint NOT NULL,job uuid,attempt uuid NOT NULL,
                incarnation uuid UNIQUE NOT NULL,correlation uuid NOT NULL,exited boolean NOT NULL DEFAULT false,
                outcome text NOT NULL DEFAULT 'IN_FLIGHT', PRIMARY KEY(org,job), UNIQUE(org,attempt),UNIQUE(org,correlation),
                FOREIGN KEY(org,job) REFERENCES isolated121.queue(org,job));""")
        for name in ("lifecycle","approval","queue","admission"):
            db.execute(f"ALTER TABLE isolated121.{name} ENABLE ROW LEVEL SECURITY")
            db.execute(f"ALTER TABLE isolated121.{name} FORCE ROW LEVEL SECURITY")
        initialize(db,org,other)

        def pair(rev, action="suspend", peer=reviewer, *, original=None, lifetime=45):
            reason = dict(suspend="security_hold", reactivate="hold_cleared", delete="tenant_closed")[action]
            request = original or Change(org, action, str(rev), reason, uuid4())
            now = int(time())
            return (request, *(jwt.encode(dict(request.claims(), sub=str(user), purpose=purpose,
                iat=now-1, exp=now+lifetime, mfa_at=now-2, iss="isolated-platform", aud="platform-lifecycle"),
                key, algorithm="EdDSA") for key,user,purpose in zip(keys,(actor,peer),("operate","review"))))

        def job(tenant, verified=True):
            args = tenant, 1, uuid4(), uuid4(), uuid4()
            db.execute("""INSERT INTO isolated121.queue VALUES (%s,1,%s,%s,true,%s,true,
                now()+interval '1 minute')""",(tenant,args[2],args[4],verified))
            return args

        def sender():
            instance = Sender(get_context("spawn"))
            def close():
                if instance.process.is_alive():
                    instance.process.kill()
                    instance.process.join(3)
                instance.parent.close()
                instance.child.close()
            f.stack.callback(close)
            return instance

        fixture = ManualFixture(f,port,admin)
        race, verify = exercise(f,port,fixture.point)
        first, late, foreign = job(org), job(org), job(other)
        assert not sender().start(gateway,*job(org,False))
        paused, sibling = sender(), sender()
        assert paused.start(gateway,*first) and not sender().start(gateway,*first)
        assert not gateway.change(*pair(1,peer=actor))
        request = pair(1)
        stop = fixture.http(fixture.request("STOP"))
        assert not gateway.change(*request) and fixture.command(stop)["status"]=="PENDING"
        assert fixture.invoke(fixture.ack_call(stop))=="ACKNOWLEDGED"
        advance, model = harness_simulation(port,fixture.controller)
        opened = fixture.http(fixture.request())
        race(lambda: gateway.change(*request))
        assert not gateway.change(*request)
        assert not gateway.change(*request,finish=True) and not gateway.release(org,paused)
        assert not sender().start(gateway,*late)
        assert fixture.command(opened)["status"]=="CANCELLED" and fixture.command(stop)["status"]=="ACKNOWLEDGED"
        assert model.emergency_egress()==() and model.state=="OPEN"
        assert not db.execute("SELECT 1 FROM faceaccess.auth_session WHERE organization_id=%s AND revoked_at IS NULL",(org,)).fetchone()
        assert sibling.start(gateway,*foreign)
        sibling.parent.send("submit")
        sibling.parent.send("finish")
        sibling.process.join(5)
        assert sibling.poll() and sibling.outcome=="ACCEPTED" and gateway.release(other,sibling)
        # Lost supervisor handle cannot be inferred from a timeout.
        start = monotonic()
        assert not gateway.drain(*request,[])
        assert 10 < monotonic()-start < 15.5 and not gateway.eligible(org,2)
        assert not gateway.change(*request,finish=True)
        pg_bin = db.execute("SELECT setting FROM pg_config WHERE name='BINDIR'").fetchone()["setting"]
        def offline():
            model.emergency_egress()
            model.obstacle(False)
            model.passage()
            assert model.state=="CLOSING"
            advance()
            assert model.state=="CLOSED"
            model.emergency_egress()
            assert model.state=="OPEN"
        change_db(port, admin, pg_bin, f.directory, offline)
        db = f.stack.enter_context(connect(port, admin, "barrier121_restart", autocommit=True))
        gateway = Barrier(db, *(key.public_key() for key in keys))
        assert not gateway.change(*request,finish=True) and not sender().start(gateway,*late)
        retry = pair(2)
        assert gateway.change(*retry)
        assert not gateway.change(*retry,finish=True)
        paused.parent.send("submit")
        assert paused.parent.poll(5)
        paused.process.kill()
        paused.process.join(5)
        assert paused.poll() and paused.outcome=="UNKNOWN" and gateway.release(org,paused)
        # A newly signed pair from the same identities cannot replace reserved assertions.
        assert not gateway.change(*pair(2,original=retry[0],lifetime=40),finish=True)
        assert not gateway.change(*pair(2,original=retry[0],lifetime=0),finish=True)
        with audit_failure(db,"isolated121_suspended"):
            try:
                gateway.change(*retry,finish=True)
                raise AssertionError("Missing audit rollback")
            except RaiseException:
                pass
        assert gateway.drain(*retry,[]) and not gateway.change(*retry,finish=True)
        _,_,_,attempt,correlation = first
        signature = keys[2].sign(f"accepted:{org}:{attempt}:{correlation}".encode())
        assert not gateway.reconcile(other,attempt,correlation,signature)
        assert gateway.reconcile(org,attempt,correlation,signature)
        assert not gateway.reconcile(org,attempt,correlation,signature)
        assert gateway.change(*pair(3,"reactivate")) and gateway.eligible(org,4)
        verify()
        assert not gateway.eligible(org,1) and not sender().start(gateway,*late)
        assert not gateway.change(*request) and gateway.eligible(other,1)
        blocked = sender()
        new_job, token = uuid4(), uuid4()
        db.execute("""INSERT INTO isolated121.queue VALUES (%s,4,%s,%s,true,true,true,
            now()+interval '1 minute')""", (org,new_job,token))
        assert blocked.start(gateway,org,4,new_job,uuid4(),token)
        final = pair(4)
        assert gateway.change(*final) and gateway.drain(*final,[blocked])
        assert blocked.terminated and blocked.closed and blocked.outcome=="UNKNOWN"
        assert gateway.change(*pair(5,"delete")) and not gateway.change(*pair(6,"reactivate"))
        assert db.execute("SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND starts_with(action,'isolated121_')",(org,)).fetchone()["n"]==7
        print("121 passed: disposable drain, lost handle, sibling, crash quarantine, reconciliation and rollback",flush=True)
