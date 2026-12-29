"""Step 156. Synthetic, in-memory archives and a second quarantined PostgreSQL cluster."""
import base64
import os
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from access_control_acceptance import (direct, enrollment, enroll_terminal, proof, revoke_permission,
                                       start_subjects, start_terminal)
from activation_concurrency import DATABASE, SERVICE_LOGINS, api, require, verify_target_environment
from api_boundary_acceptance import privileges
from backend.biometric_custody import synthetic_vector
from backend.recognition_custody import _RecognitionCustody
from biometric_management_smoke import change, queue, rows
from biometric_privacy_acceptance import cohort, confirm
from notification_provider_workflow_acceptance import NotificationFixture
from user_management_api_smoke import api_fixture

HOST = "127.0.0.1"
MAX = 32 * 1024 * 1024


def tool(folder, name, *args, data=None, env=None):
    result = subprocess.run([folder / (name + ".exe"), *args], input=data, env=env,
                            stdout=subprocess.PIPE if name == "pg_dump" else subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=60)
    require(result.returncode == 0, name + " failed " + str(result.returncode))
    return result.stdout


def check(db, directory, port):
    item = db.execute("""SELECT current_setting('data_directory') AS dir,inet_server_port() AS port,
        current_setting('server_version_num') AS v""").fetchone()
    require(item["v"] == "170012" and item["port"] == port and Path(item["dir"]).resolve() == directory.resolve()
            and directory.parent.name.startswith("faceaccess-pg-test-"), "Disposable cluster guard")


@contextmanager
def recovery(folder, f, admin, source_port):
    with tempfile.TemporaryDirectory(prefix="faceaccess-pg-test-", dir=f.root) as temp:
        root = Path(temp)
        path = root / "data"
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            port = listener.getsockname()[1]
        require(port > 1024 and port not in (5432, source_port), "Recovery port")
        secret = secrets.token_hex(32)
        pw = root / "init"
        pw.write_text(secret, encoding="ascii")
        auth = root / "pass"
        auth.write_text(f"{HOST}:{port}:*:{admin}:{secret}\n", encoding="ascii")
        env = {k:v for k,v in os.environ.items() if not k.startswith("PG")}
        env["PGPASSFILE"] = str(auth)
        tool(folder, "initdb", "-D", path, "-U", admin, "--auth=scram-sha-256", "--pwfile", pw,
             "--encoding=UTF8", "--no-locale", env=env)
        pw.unlink()
        def db(name, role=admin, password=secret):
            return psycopg.connect(host=HOST, port=port, user=role, password=password, dbname=name,
                                   connect_timeout=4, autocommit=True, row_factory=dict_row)
        try:
            tool(folder, "pg_ctl", "-D", path, "-l", root / "server.log", "-o", f"-h {HOST} -p {port}",
                 "-w", "start", env=env)
            with db("postgres") as ctl:
                check(ctl, path, port)
                # Only names and grants from this newly provisioned fixture, never login secrets.
                for role in rows(f, """SELECT rolname,rolinherit FROM pg_roles WHERE rolname !~ '^pg_'
                        AND rolname<>current_user"""):
                    ctl.execute(sql.SQL("CREATE ROLE {} NOLOGIN " + ("INHERIT" if role["rolinherit"] else "NOINHERIT"))
                                .format(sql.Identifier(role["rolname"])))
                for grant in rows(f, """SELECT r.rolname AS parent,m.rolname AS member,g.inherit_option,g.set_option
                        FROM pg_auth_members g JOIN pg_roles r ON r.oid=g.roleid JOIN pg_roles m ON m.oid=g.member
                        WHERE m.rolname !~ '^pg_' AND m.rolname<>current_user"""):
                    ctl.execute(sql.SQL("GRANT {} TO {} WITH INHERIT {}, SET {}").format(
                        sql.Identifier(grant["parent"]), sql.Identifier(grant["member"]),
                        sql.Literal(grant["inherit_option"]), sql.Literal(grant["set_option"])))
                yield ctl, db, port, env, path
        finally:
            if (path / "postmaster.pid").exists():
                tool(folder, "pg_ctl", "-D", path, "-m", "fast", "-w", "stop", env=env)


def inventory(db):
    def query(statement):
        return db.execute(statement).fetchall()
    db.execute("SET timezone='UTC'")
    db.execute('SET search_path=pg_catalog,public')
    state = {}
    for row in query("""SELECT nspname AS ns,relname AS name FROM pg_class c JOIN pg_namespace n
            ON n.oid=c.relnamespace WHERE nspname LIKE 'faceaccess%' AND relkind='r'"""):
        table = sql.Identifier(row["ns"], row["name"])
        records = db.execute(sql.SQL("""SELECT to_jsonb(t)->>'organization_id' AS org,count(*) AS n,
            sha256(convert_to(string_agg(to_jsonb(t)::text,',' ORDER BY to_jsonb(t)::text COLLATE "C"),'UTF8')) AS digest
            FROM {} AS t GROUP BY 1 ORDER BY 1""").format(table)).fetchall()
        state[row["ns"], row["name"]] = records
    state["extensions"] = query("SELECT extname,extversion FROM pg_extension ORDER BY 1")
    state["objects"] = query("""SELECT nspname,relname,relkind,relowner::regrole::text,relrowsecurity,relforcerowsecurity
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE nspname LIKE 'faceaccess%' ORDER BY 1,2""")
    state["routines"] = query("""SELECT nspname,proname,pg_get_function_identity_arguments(p.oid),proowner::regrole::text,
        prosecdef FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE nspname LIKE 'faceaccess%'
        ORDER BY 1,2,3""")
    state["constraints"] = query("""SELECT conrelid::regclass::text AS relation,conname,contype::text,pg_get_constraintdef(c.oid) AS definition,convalidated
        FROM pg_constraint c JOIN pg_namespace n ON n.oid=c.connamespace
        WHERE nspname LIKE 'faceaccess%' ORDER BY 1,2""")
    # pg_dump reparses CHECKs (e.g. array-wide varchar casts become element casts).
    # Ask the same PostgreSQL parser for the canonical form on both sides.
    with db.transaction(force_rollback=True):
        previous = None
        for item in state["constraints"]:
            if item["contype"] != "c":
                continue
            relation = item["relation"]
            if relation != previous:
                if previous:
                    db.execute("DROP TABLE pg_temp.restore_check")
                db.execute(sql.SQL("CREATE TEMP TABLE restore_check (LIKE {})").format(
                    sql.Identifier(*relation.split("."))))
                previous = relation
            db.execute(sql.SQL("ALTER TABLE pg_temp.restore_check ADD CONSTRAINT {} {}").format(
                sql.Identifier(item["conname"]), sql.SQL(item["definition"])))
            item["definition"] = db.execute("""SELECT pg_get_constraintdef(oid) AS definition
                FROM pg_constraint WHERE conrelid='pg_temp.restore_check'::regclass AND conname=%s""",
                (item["conname"],)).fetchone()["definition"]
    state["sequences"] = query("""SELECT schemaname,sequencename,last_value FROM pg_sequences
        WHERE schemaname LIKE 'faceaccess%' ORDER BY 1,2""")
    return state


def unseal(key, label, sealed, manifest):
    require((len(sealed), sha256(sealed).digest()) == manifest, "Archive integrity")
    return AESGCM(key).decrypt(sealed[:12], sealed[12:], label)


def snapshot(folder, f, port, admin, label, key):
    before = time.monotonic()
    state = inventory(f.observer)
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    data = tool(folder, "pg_dump", "-h", HOST, "-p", str(port), "-U", admin, "-w", "-Fc",
                "--exclude-table-data=lifecycle.worker_generation", DATABASE)
    require(0 < len(data) <= MAX, "Archive size")
    nonce = os.urandom(12)
    sealed = nonce + AESGCM(key).encrypt(nonce, data, label)
    manifest = len(sealed), sha256(sealed).digest()
    for wrong, artifact in ((key, sealed[:-1]), (key, sealed[:-1]+bytes([sealed[-1]^1])),
                            (os.urandom(32), sealed), (None, sealed)):
        try:
            unseal(wrong, label, artifact, manifest)
        except (AssertionError, InvalidTag, TypeError):
            continue
        raise AssertionError("Invalid archive accepted")
    print("156 snapshot", label.decode(), stamp, len(sealed), round(time.monotonic()-before, 3), flush=True)
    return label, sealed, manifest, state

def setup(f, port, index):
    cases, request, control = cohort(f, port, ["withdraw", "removal", "deletion"] if not index else ["withdraw"])
    queue(f, *cases["withdraw"][:3])
    point = rows(f, "SELECT access_point_id,zone_id FROM faceaccess.access_point WHERE organization_id=%s", f.org)[0]
    n = NotificationFixture(f, port, point["access_point_id"])
    recipient = n.configure(index, ("EMAIL",))
    n.source(recipient)
    with f.observer.transaction(force_rollback=True):
        n.source(recipient)
    require(n.generate() == {"inserted": 1}, "Queue rollback")
    user, password, (_, identity, _) = enrollment(f, port)
    certs, origin, *_ = start_terminal(f, port)
    terminal = enroll_terminal(f, certs, origin, point["access_point_id"])
    s = SimpleNamespace(f=f, uid=user["user_id"], zone=point["zone_id"], terminal=terminal,
                        password=password, origin=origin)
    grant = direct(s)
    return SimpleNamespace(**vars(s), user=user, identity=identity, cases=cases, request=request,
                           control=control, n=n, recipient=recipient, grant=grant)


def invalidate(s, port, witness):
    f = s.f
    control, send, *_ = start_subjects(f, port, {"revoke": (s.user, s.identity)})
    token = control.call("authenticate", account="revoke", password=s.identity)["token"]
    intent = dict(token=token, action="revoke")
    challenge = control.call("view", **intent)["challenge"]
    evidence = control.call("confirm", **intent, challenge=challenge, confirmed=True)["evidence_id"]
    send("/subjects/terminal-password/revoke", dict(request_id=str(uuid4()), evidence_id=evidence), 204, token=token)
    witness.checkpoint(f.observer)
    revoke_permission(s, s.grant)
    witness.checkpoint(f.observer)
    revision = rows(f, "SELECT revision FROM faceaccess.device WHERE organization_id=%s AND device_id=%s",
                    f.org, s.terminal.id)[0]["revision"]
    change(f, "devices/retire", device_id=s.terminal.id, expected_revision=revision)
    witness.checkpoint(f.observer)
    uid, cid, tid, _, token, *_ = s.cases["withdraw"]
    evidence = confirm(s.control, token, "withdraw", consent_id=cid)
    s.request("withdraw", dict(consent_id=cid, request_id=str(uuid4()), evidence_id=evidence["evidence_id"]), token, 200)
    witness.checkpoint(f.observer)
    uid, _, tid, *_ = s.cases["removal"]
    change(f, "biometrics/templates/remove", 204, user_id=uid, template_id=tid, expected_revision=1)
    witness.checkpoint(f.observer)
    uid, *_, revision = s.cases["deletion"]
    change(f, "users/delete", user_id=uid, expected_updated_at=revision, expected_active=True)
    witness.checkpoint(f.observer)
    s.n.opt_out(s.recipient, "EMAIL")
    witness.checkpoint(f.observer)
    f.request("logout", {"organization": f.org}, cookie=f.refresh, status=204)
    witness.checkpoint(f.observer)


def exposure(db, s):
    return db.execute("""SELECT
        (SELECT count(*) FROM faceaccess.auth_session WHERE organization_id=%(o)s AND revoked_at IS NULL) sessions,
        (SELECT count(*) FROM faceaccess.user_credential WHERE organization_id=%(o)s AND user_id=%(u)s AND revoked_at IS NULL) credentials,
        (SELECT count(*) FROM faceaccess.device WHERE organization_id=%(o)s AND device_id=%(d)s AND revoked_at IS NULL) devices,
        (SELECT count(*) FROM faceaccess.permission WHERE organization_id=%(o)s AND status='ACTIVE') grants,
        (SELECT count(*) FROM faceaccess.biometric_consent WHERE organization_id=%(o)s AND user_id=%(w)s AND withdrawn_at IS NULL) consent,
        (SELECT count(*) FROM faceaccess.face_data WHERE organization_id=%(o)s) templates,
        (SELECT count(*) FROM faceaccess.app_user WHERE organization_id=%(o)s AND user_id=%(x)s AND deleted_at IS NULL) accounts,
        (SELECT count(*) FROM faceaccess.notification_preference WHERE organization_id=%(o)s AND is_enabled) preferences,
        (SELECT count(*) FROM faceaccess.notification WHERE organization_id=%(o)s AND status='PENDING') jobs,
        (SELECT count(*) FROM faceaccess.gate_command WHERE organization_id=%(o)s AND face_data_id IS NOT NULL AND status='PENDING') opens""",
        dict(o=s.f.org, u=s.uid, d=s.terminal.id, w=s.cases["withdraw"][0], x=s.cases["deletion"][0])).fetchone()


def reconciled(observed, record, epoch):
    return bool(record and record.get("epoch") == epoch and record.get("exposure") == observed
                and observed and not any(observed.values()))


def controls(db, sibling, a):
    f = sibling.f
    record = db.execute("""SELECT organization_id org,user_id subject,consent_id consent,face_data_id template_id,
        template_revision revision,template_binding_id::text binding,embedding_dimension dimension,model_name,
        model_version,encryption_version,encryption_key_ref key_ref,embedding_encrypted envelope
        FROM faceaccess.face_data WHERE organization_id=%s""", (f.org,)).fetchone()
    record["envelope"] = base64.b64encode(record["envelope"]).decode()
    for key, binding, success in ((f.biometric_key, record["binding"], True),
                                  (os.urandom(32), record["binding"], False),
                                  (f.biometric_key, str(uuid4()), False)):
        custody = _RecognitionCustody({(f.org,record["key_ref"]): key})
        try:
            result = custody("match", org=f.org, query_embedding=base64.b64encode(synthetic_vector("basis-0")).decode(),
                             templates=[dict(record, binding=binding)])
        except InvalidTag:
            require(not success, "Control recovery failed")
        else:
            require(success and result == {"outcome":"MATCH","subject_id":sibling.cases["withdraw"][0]}, "Custody")
    contact = db.execute("SELECT email_encrypted FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s",
                         (f.org, sibling.recipient)).fetchone()["email_encrypted"]
    require(sibling.n.custody.call("open", org=f.org, user=sibling.recipient, channel="EMAIL",
            value=base64.b64encode(contact).decode()) == "notify1@example.invalid", "Contact recovery")
    for source in (sibling, a):
        require(not source.n.smtp.received and not source.n.wa.calls, "Restoration delivered a job")


def restricted(ctl, db, connect, name, s, sibling, attempt):
    from backend.administrator_auth import AdminTokens
    logins = ("history_reader","terminal_proof","device_identity")
    for role in logins:
        user = SERVICE_LOGINS[role]
        secret = secrets.token_hex(32)
        ctl.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(user), sql.Literal(secret)))
        db.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(name),sql.Identifier(user)))
        with connect(name, user, secret) as worker:
            try:
                worker.execute("SELECT * FROM faceaccess.face_data")
            except psycopg.errors.InsufficientPrivilege:
                pass
            else:
                raise AssertionError("Direct worker read")
            if role == "history_reader":
                now = datetime.now(timezone.utc)
                for owner, org, length in ((sibling.f,sibling.f.org,3), (sibling.f,s.f.org,0), (s.f,s.f.org,0)):
                    binding = AdminTokens(owner.clients["signing_key"]).validate("Bearer "+owner.token, owner.org, include_expiry=True)
                    page = api(worker, "admin_access_history", (org,*binding,now-timedelta(hours=1),
                        now+timedelta(hours=1),None,None,None,None,None,None))["admin_access_history"]
                    require((len(page["items"]) == length if length else page is None), "Restored isolation")
            elif role == "terminal_proof":
                t = s.terminal
                require(api(worker, "consume_terminal_password", (s.f.org,t.id,bytes.fromhex(t.fingerprint),t.until,
                    attempt["attempt_id"],t.point,attempt["request_id"]))["consume_terminal_password"] is None, "Stale proof")
            else:
                t = s.terminal
                require(api(worker, "verify_device", (s.f.org,t.id,bytes.fromhex(t.fingerprint),t.until))["verify_device"] is None,
                        "Retired device")
        ctl.execute(sql.SQL("ALTER ROLE {} NOLOGIN PASSWORD NULL").format(sql.Identifier(user)))
        require(ctl.execute("""SELECT NOT rolcanlogin AND rolpassword IS NULL AS retired
            FROM pg_authid WHERE rolname=%s""",(user,)).fetchone()["retired"], "Restore credential retained")
        try:
            with connect(name, user, secret):
                raise AssertionError("Retired restore credential accepted")
        except psycopg.OperationalError:
            # Rule out a service outage masking the negative probe.
            with connect(name) as observer:
                require(observer.execute("SELECT 1 AS alive").fetchone()["alive"] == 1, "Restore unavailable")


@contextmanager
def restored(folder,ctl,connect,target,env,path,name,archive_key,label,sealed,manifest,state):
    ctl.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(name)))
    ctl.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
    tool(folder, "pg_restore", "-h", HOST, "-p", str(target), "-U", ctl.info.user, "-w", "--exit-on-error",
         "--single-transaction", "-d", name, data=unseal(archive_key,label,sealed,manifest), env=env)
    with connect(name) as db:
        check(db, path, target)
        require(not db.execute("""SELECT 1 FROM pg_authid WHERE rolname<>current_user
                AND (rolcanlogin OR rolpassword IS NOT NULL)""").fetchone(), "Inherited login or verifier")
        restored = inventory(db)
        require(restored == state, "Inventory mismatch " + str([k for k in state if restored.get(k)!=state[k]]))
        yield db


def quarantine_35(port, admin, folder, directory):
    """Archive-only synthetic rows. No platform requests, transitions or service logins."""
    from activation_concurrency import connect as source
    from restriction_ledger import Witness, discrepancy
    verify_target_environment(port)
    with source(port,admin,"restore156",autocommit=True) as db:
        check(db,directory,port)
        assert db.execute("SELECT max(version) v FROM faceaccess.schema_migrations").fetchone()["v"] == 35
        assert not db.execute("SELECT 1 FROM faceaccess.organization").fetchone()
        db.execute(Path("database/bootstrap/isolated_121_cutover.sql").read_text())
        # Revision initialization pins one tenant per transaction.
        tenants = [db.execute("""INSERT INTO faceaccess.organization
            (name,slug,address,updated_at) VALUES ('Archive fixture',%s,'Synthetic',now())
            RETURNING organization_id""", (slug,)).fetchone()["organization_id"]
            for slug in ("restore-approval","restore-admission")]
        f = SimpleNamespace(root=directory.parent,observer=db)
        # The source OID is a canary. Never transfer it or issue a service credential.
        db.execute("""INSERT INTO lifecycle.worker_generation SELECT org,current_user::regrole::oid,revision
                      FROM lifecycle.state""")
        assert db.execute("SELECT count(*) n FROM lifecycle.worker_generation").fetchone()["n"] == 2
        key = os.urandom(32)
        before = snapshot(folder,f,port,admin,b"before",key)
        # Orphaned records must fence even an otherwise active tenant.
        db.execute("""INSERT INTO lifecycle.approval VALUES
                   (%s,%s,%s,%s,%s,now()-interval '1 hour','DRAINING')""",
                   (tenants[0],uuid4(),uuid4(),uuid4(),os.urandom(32)))
        attempt = uuid4()
        db.execute("""INSERT INTO lifecycle.admission VALUES
                   (%s,%s,1,NULL,%s,%s,false,'UNKNOWN')""",(tenants[1],attempt,str(attempt),uuid4()))
        after = snapshot(folder,f,port,admin,b"after",key)
        with recovery(folder,f,admin,port) as (ctl,connect,target,env,path):
            for label,sealed,manifest,state in (before,after):
                witnesses = [Witness(db,org,manifest[1]) for org in tenants]
                for w in witnesses:
                    w.checkpoint(db)
                name = "restore_"+label.decode()
                with restored(folder,ctl,connect,target,env,path,name,key,label,sealed,manifest,state) as restored_db:
                    assert not restored_db.execute("SELECT 1 FROM lifecycle.worker_generation").fetchone()
                    require(not restored_db.execute("""SELECT 1 FROM pg_auth_members m
                        JOIN pg_roles p ON p.oid=m.roleid JOIN pg_roles c ON c.oid=m.member
                        WHERE p.rolname LIKE 'fa121_%' AND c.rolname LIKE 'fa_step43_%'""").fetchone(),
                            "Unexpected cutover worker grant")
                    from monitoring_review import Monitor
                    incidents = []
                    def collect(event):
                        incidents.append(event)
                        return True
                    for w,hold in zip(witnesses,("approval-hold","lifecycle-hold")):
                        review = Monitor()
                        result = discrepancy(restored_db,manifest[1],w,w.head,revision=1)
                        assert result == ("divergent" if label==b"before" else hold), result
                        review.restriction(0,"restore",result,collect)
                        if label==b"after":
                            if hold=="approval-hold":
                                pending = restored_db.execute("SELECT target FROM lifecycle.approval").fetchone()
                                review.restriction(1,"drain",pending["target"],collect)
                            for stale in (None,0,2):
                                reason = discrepancy(restored_db,manifest[1],w,w.head,revision=stale)
                                assert reason=="missing-or-stale"
                                review.restriction(2,"restore",reason,collect)
                    require([e[-1] for e in incidents]==(["restore","drain","restore"] if label==b"after"
                            else ["restore","restore"]), "Recovery incident routing")
                    print("156 isolated 0035",name,"two fenced tenants, zero trusted login bindings",flush=True)


def run(port, admin, folder, *, schedule=None):
    verify_target_environment(port)
    for role in ("terminal_verify","terminal_proof","terminal_evidence","terminal_setup"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    options = dict(biometrics=True, history=True, permissions=True, facilities=True, devices=True)
    with api_fixture(port,admin,**options) as f, api_fixture(port,admin,**options) as other:
        check(f.observer, Path(f.directory), port)
        key = os.urandom(32)
        s, sibling = setup(f,port,0), setup(other,port,1)
        attempt = proof(s)
        from retention_recovery import OBSERVE
        f.observer.execute(OBSERVE)
        f.observer.execute("""INSERT INTO dry152.pending(org,template,consent,generation,policy,cutoff,held)
            SELECT organization_id,face_data_id,consent_id,template_revision,'fixture-v1',10,int4range(12,15)
            FROM faceaccess.face_data""")
        from restriction_ledger import Witness, discrepancy

        def invalidate_after(archive):
            witness = Witness(f.observer,f.org,archive)
            witness.checkpoint(f.observer)
            stale_head = witness.head
            invalidate(s,port,witness)
            return witness, stale_head

        if schedule:
            primary, fallback, witness, stale_head = schedule(folder,f,port,admin,invalidate_after)
            cases = [("fallback",*fallback),("b",*primary)]
        else:
            a = snapshot(folder,f,port,admin,b"A",key)
            witness, stale_head = invalidate_after(a[2][1])
            cases = [("a",a,key),("b",snapshot(folder,f,port,admin,b"B",key),key)]
        epoch = uuid4()
        record = dict(epoch=epoch, exposure=exposure(f.observer,s))
        require(not any(record["exposure"].values()), "Source invalidation")
        post = Witness(f.observer,f.org,cases[1][1][2][1])
        post.checkpoint(f.observer)
        assert post.evidence == witness.evidence
        assert f.observer.execute("SELECT count(*) n FROM dry152.removed WHERE org=%s",
                                  (f.org,)).fetchone()["n"] == 3
        with recovery(folder, f, admin, port) as (ctl, connect, target, env, path):
            for slot, (label, sealed, manifest, state), archive_key in cases:
                start = time.monotonic()
                name = "restore_"+slot
                with restored(folder,ctl,connect,target,env,path,name,archive_key,label,sealed,manifest,state) as db:
                    privileges(SimpleNamespace(observer=db))
                    observed = exposure(db,s)
                    for bad in (None, dict(record,epoch=uuid4()),dict(epoch=epoch),dict(record,exposure={})):
                        require(not reconciled(observed,bad,epoch), "Incomplete reconciliation")
                    if slot in ("a","fallback"):
                        require(not reconciled(observed,record,epoch) and all(observed.values())
                                and observed["templates"] == 3, "Missing resurrection evidence")
                        assert discrepancy(db,manifest[1],None,witness.head)=="missing-or-stale"
                        assert discrepancy(db,manifest[1],witness,stale_head)=="missing-or-stale"
                        assert discrepancy(db,manifest[1],witness,witness.head)=="divergent"
                        before=inventory(db)
                        witness.drill(db,connect,manifest[1])
                        assert discrepancy(db,manifest[1],witness,witness.head)=="compared-only"
                        assert reconciled(exposure(db,s),record,epoch)
                        after=inventory(db)
                        for item in ("objects","constraints","routines","sequences","extensions",
                                     ("faceaccess","access_log"),("faceaccess","audit_log")):
                            assert before[item]==after[item]
                        privileges(SimpleNamespace(observer=db))
                        controls(db,sibling,s)
                        restricted(ctl,db,connect,name,s,sibling,attempt)
                    else:
                        require(reconciled(observed,record,epoch), "Invalid final fixture")
                        assert post.matches(db,manifest[1]) and not witness.matches(db,manifest[1])
                        with db.transaction(force_rollback=True):
                            db.execute("UPDATE dry152.pending SET held=int4range(0,99) WHERE org=%s",(f.org,))
                            assert not post.matches(db,manifest[1])
                        controls(db,sibling,s)
                        restricted(ctl,db,connect,name,s,sibling,attempt)
                    print("156 restore",name,len(state),observed,round(time.monotonic()-start,3),flush=True)
                ctl.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))
    print("156 passed:", len(cases), "quarantined snapshots, integrity, custody, grants, isolation and recovery", flush=True)



if __name__ == "__main__":
    import sys
    quarantine_35(int(sys.argv[1]),sys.argv[2],Path(sys.argv[3]),Path(sys.argv[4]))
