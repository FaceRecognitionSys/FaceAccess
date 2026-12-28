"""Private drain protocol for the disposable integration composition only.

No application route, service grant, external transport or automatic backfill.
"""
from contextlib import contextmanager
from hashlib import sha256
from time import monotonic, sleep
from cryptography.exceptions import InvalidSignature
from uuid import UUID, uuid4

import jwt
from psycopg.types.json import Jsonb

from .platform_approval import check_pair


class Barrier:
    def __init__(self, connection, operator_key, reviewer_key, receipt_key):
        if connection.info.dbname != "faceaccess_role_test" or connection.info.host != "127.0.0.1":
            raise ValueError("Disposable cluster required")
        self.db = connection
        self.keys = dict(operator_key=operator_key, reviewer_key=reviewer_key)
        self.deadlines = {}
        self.receipt_key = receipt_key

    def reconcile(self, tenant, attempt, correlation, signature):
        try:
            self.receipt_key.verify(signature, f"accepted:{tenant}:{attempt}:{correlation}".encode())
        except InvalidSignature:
            return False
        with self.locked(tenant):
            return bool(self.db.execute("""UPDATE isolated121.admission SET outcome='ACCEPTED'
                WHERE org=%s AND attempt=%s AND correlation=%s AND exited AND outcome='UNKNOWN'
                RETURNING job""", (tenant, attempt, correlation)).fetchone())

    @contextmanager
    def locked(self, tenant):
        with self.db.transaction():
            self.db.execute("SET LOCAL lock_timeout='500ms'")
            self.db.execute("SET LOCAL statement_timeout='1s'")
            self.db.execute("SELECT pg_advisory_xact_lock(%s)", (tenant,))
            self.db.execute("SELECT faceaccess.set_tenant_context(%s)", (tenant,))
            row = self.db.execute("SELECT * FROM isolated121.lifecycle WHERE org=%s FOR UPDATE", (tenant,)).fetchone()
            if not row:
                raise PermissionError("No lifecycle revision")
            yield row

    def eligible(self, tenant, revision):
        with self.locked(tenant) as state:
            return state["phase"] == "ACTIVE" and state["revision"] == revision

    def admit(self, tenant, revision, job, attempt, incarnation, correlation):
        # The gateway calls this before starting its single-use child.
        with self.locked(tenant) as state:
            if state["phase"] != "ACTIVE" or state["revision"] != revision:
                return False
            return bool(self.db.execute("""INSERT INTO isolated121.admission
                (org,revision,job,attempt,incarnation,correlation)
                SELECT org,revision,job,%s,%s,correlation FROM isolated121.queue
                WHERE org=%s AND revision=%s AND job=%s AND correlation=%s AND approved
                  AND verified AND opted_in AND NOT cancelled AND valid_until>clock_timestamp()
                ON CONFLICT DO NOTHING RETURNING job""",
                (attempt, incarnation, tenant, revision, job, correlation)).fetchone())

    def release(self, tenant, sender):
        # Only the originating supervisor owns the OS process handle and pipe.
        if sender.process.exitcode is None or not sender.closed:
            return False
        with self.locked(tenant):
            return bool(self.db.execute("""UPDATE isolated121.admission SET exited=true,outcome=%s
                WHERE org=%s AND incarnation=%s AND NOT exited RETURNING job""",
                (sender.outcome, tenant, sender.incarnation)).fetchone())

    def change(self, request, operator, reviewer, *, finish=False):
        org, rid = request.organization, request.request_id
        started = monotonic()
        with self.locked(org) as state:
            if not check_pair(request, operator, reviewer, **self.keys):
                return False
            phase, rev = state["phase"], state["revision"]
            if finish:
                if (request.action != "suspend" or phase != "DRAINING" or state["pending"] != rid
                        or request.revision != str(rev-1) or not self.in_time(rid, org)):
                    return False
                if self.db.execute("SELECT 1 FROM isolated121.admission WHERE org=%s AND NOT exited", (org,)).fetchone():
                    return False
                target = "SUSPENDED"
            else:
                if request.revision != str(rev):
                    return False
                target = {("ACTIVE","suspend"):"DRAINING", ("DRAINING","suspend"):"DRAINING",
                          ("SUSPENDED","reactivate"):"ACTIVE", ("SUSPENDED","delete"):"DELETED"}.get((phase,request.action))
                if not target:
                    return False
                rev += 1
            # Step 63 revocation cancels every pending manual command. Never
            # let an organization change revoke a STOP while it is pending.
            if self.db.execute("""SELECT 1 FROM faceaccess.gate_command WHERE organization_id=%s
                    AND command_type='STOP' AND status='PENDING'""",(org,)).fetchone():
                return False
            # Identity claims have passed the fixed-purpose signature checks above.
            people = [UUID(jwt.decode(t, k, algorithms=["EdDSA"], audience="platform-lifecycle",
                                      issuer="isolated-platform")["sub"])
                      for t,k in ((operator,self.keys["operator_key"]),(reviewer,self.keys["reviewer_key"]))]
            # Pin the two signed assertions reserved by this specific drain.
            binding = sha256((operator+"."+reviewer).encode("ascii")).digest()
            if finish:
                if not self.db.execute("""UPDATE isolated121.approval SET consumed=true
                    WHERE org=%s AND request=%s AND actor=%s AND reviewer=%s AND binding=%s AND NOT consumed RETURNING org""",
                    (org,rid,*people,binding)).fetchone():
                    return False
            elif not self.db.execute("""INSERT INTO isolated121.approval VALUES (%s,%s,%s,%s,%s,%s)
                    ON CONFLICT DO NOTHING RETURNING org""",(org,rid,*people,target!="DRAINING",binding)).fetchone():
                return False
            draining = target=="DRAINING"
            self.db.execute("""UPDATE isolated121.lifecycle SET revision=%s,phase=%s,pending=%s,
                deadline=CASE WHEN %s THEN clock_timestamp()+interval '15 seconds' END WHERE org=%s""",
                (rev,target,rid if draining else None,draining,org))
            if draining:
                self.deadlines[rid] = started+15
                self.db.execute("UPDATE isolated121.queue SET cancelled=true WHERE org=%s AND NOT cancelled",(org,))
                self.db.execute("""UPDATE faceaccess.auth_session SET revoked_at=clock_timestamp(),
                    revocation_reason='identity_changed' WHERE organization_id=%s AND revoked_at IS NULL""",(org,))
                self.db.execute("""UPDATE faceaccess.auth_refresh_token SET revoked_at=clock_timestamp()
                    WHERE organization_id=%s AND revoked_at IS NULL""",(org,))
                self.db.execute("""UPDATE faceaccess.gate_command SET status='CANCELLED',completed_at=clock_timestamp()
                    WHERE organization_id=%s AND command_type='OPEN' AND status='PENDING'""",(org,))
                self.db.execute("""UPDATE faceaccess.notification SET status='CANCELLED',cancelled_at=clock_timestamp(),
                    claim_id=NULL,claimed_until=NULL,next_attempt_at=NULL
                    WHERE organization_id=%s AND status IN ('PENDING','RETRY','PROCESSING')
                    AND last_error_code IS DISTINCT FROM 'HANDOFF_STARTED'""",(org,))
            self.db.execute("""UPDATE faceaccess.organization SET is_active=%s,updated_at=clock_timestamp(),
                deleted_at=CASE WHEN %s THEN clock_timestamp() END WHERE organization_id=%s""",
                (target=="ACTIVE",target=="DELETED",org))
            self.db.execute("""INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,
                target_id,outcome,request_id,metadata) VALUES(%s,'SYSTEM',%s,'organization',%s,'SUCCESS',%s,%s)""",
                (org,"isolated121_"+target.lower(),org,rid,Jsonb(dict(revision=rev,actor=str(people[0]),
                    reviewer=str(people[1]),reason=request.reason))))
            if not check_pair(request, operator, reviewer, **self.keys) or (finish and (
                    monotonic()>=self.deadlines[rid] or self.db.execute("SELECT clock_timestamp()>=%s AS late",
                    (state["deadline"],)).fetchone()["late"])):
                raise TimeoutError("Expired approval or drain")
            return True

    def in_time(self, rid, org):
        return monotonic()<self.deadlines.get(rid,0) and self.db.execute(
            "SELECT clock_timestamp()<deadline AS valid FROM isolated121.lifecycle WHERE org=%s",(org,)).fetchone()["valid"]

    def drain(self, request, operator, reviewer, senders):
        deadline = self.deadlines.get(request.request_id,0)
        while monotonic() < deadline:
            for sender in senders:
                if sender.poll(terminate=monotonic()>=deadline-5):
                    self.release(request.organization,sender)
            if self.change(request,operator,reviewer,finish=True):
                return True
            sleep(.1)
        return False


def _record(pipe):
    # No adapter credentials, detached tasks or external sockets in this composition.
    with pipe:
        if pipe.recv() == "submit":
            pipe.send("ACCEPTED")
            try:
                pipe.recv()  # permit deterministic crash injection before acknowledgement
            except (EOFError, OSError):
                # A supervisor disappearing after submission cannot attest success.
                raise SystemExit(1) from None


class Sender:
    """One fixed recording-sink child, no transport retries or subprocesses."""
    def __init__(self, context):
        self.incarnation = uuid4()
        self.parent, self.child = context.Pipe()
        self.process = context.Process(target=_record,args=(self.child,),daemon=True)
        self.closed = self.terminated = False
        self.outcome = "UNKNOWN"

    def start(self, barrier, tenant, revision, job, attempt, correlation):
        if self.closed or self.process.pid is not None:
            return False
        if not barrier.admit(tenant,revision,job,attempt,self.incarnation,correlation):
            self.parent.close()
            self.child.close()
            self.closed = True
            return False
        self.process.start()
        self.child.close()
        return True

    def poll(self, *, terminate=False):
        if self.closed:
            return False
        if self.process.is_alive() and terminate and not self.terminated:
            self.terminated = True
            self.process.terminate()
        self.process.join(0)
        if self.process.exitcode is None:
            return False
        try:
            if self.process.exitcode == 0 and self.parent.poll() and self.parent.recv()=="ACCEPTED":
                self.outcome = "ACCEPTED"
        except (EOFError,OSError):
            pass
        self.parent.close()
        self.closed = True
        return True
