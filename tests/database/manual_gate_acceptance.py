"""Step 63 focused and consolidated verification against a disposable database."""

import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from functools import partial
from uuid import UUID, uuid4

import jwt
import psycopg

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import change_db
from administrator_login_acceptance import audit_failure
from administrator_login_smoke import post, start_worker
from backend.activation_crypto import VerificationUnavailable
from backend.activation_runtime import PrivateClient
from backend.administrator_auth import AdminTokens, create_administrator_app
from biometric_authorization_acceptance import call, wait_for_advisory
from biometric_management_smoke import change, rows
from facial_recognition_smoke import camera_listener
from gate_command_acceptance import race
from gate_command_smoke import device_peer
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture, tls_server


CREATE = "admin_manual_gate_command"
ACK = "acknowledge_simulated_manual"
PATH = "gate-commands/manual"
OPERATIONS = {"OPEN": "AUTHORIZED_VISITOR", "CLOSE": "SECURE_AREA", "STOP": "UNEXPECTED_MOVEMENT"}


class ManualFixture:
    def __init__(self, f, port, admin):
        self.f, self.port, self.admin = f, port, admin
        self.actor = f.subject.user_id
        self.issuer = AdminTokens(f.clients["signing_key"])
        location = change(f, "facilities/locations/create", 201, name="Isolated manual fixture", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=location["location_id"], name="Manual zone", description=None)
        certs, origin, peers = camera_listener(f)
        self.point, self.other_point = (change(f, "facilities/access-points/create", 201,
            zone_id=zone["zone_id"], name=name, type="GATE")["access_point_id"] for name in ("Gate A", "Gate B"))
        self.controller = device_peer(f, certs, origin, peers, self.point, "GATE_CONTROLLER")
        self.other = device_peer(f, certs, origin, peers, self.other_point, "GATE_CONTROLLER")
        self.camera = device_peer(f, certs, origin, peers, self.point, "CAMERA")
        device_peer(f, certs, origin, peers, self.other_point, "GATE_CONTROLLER")

    def request(self, operation="OPEN", **changes):
        return dict(request_id=str(uuid4()), access_point_id=self.point, operation=operation, reason=OPERATIONS[operation]) | changes

    def session(self, *, age=0, idle=240, absolute=300, jwt_age=240):
        sid = rows(self.f, """INSERT INTO faceaccess.auth_session(organization_id,user_id,created_at,expires_at,last_seen_at,
            idle_expires_at,authentication_method,mfa_verified_at) SELECT %s,%s,t-interval '10 minutes',t+%s*interval '1 second',
            t-interval '1 second',t+%s*interval '1 second','PASSWORD_TOTP',t-%s*interval '1 second'
            FROM (SELECT clock_timestamp() AS t) clock RETURNING session_id""", self.f.org,self.actor,absolute,idle,age)[0]["session_id"]
        issued = int(time.time())
        claims = dict(org=self.f.org, sid=sid, user=self.actor, iat=issued, exp=issued+jwt_age)
        return (self.f.org,sid,self.actor,claims["exp"]), self.issuer.issue(claims)

    def create_call(self, binding, request):
        return ("manual_gate", CREATE, (*binding,UUID(request["request_id"]),request["access_point_id"],request["operation"],request["reason"]))

    def ack_call(self, value, peer=None):
        peer = self.controller if peer is None else peer
        return ("manual_gate_simulator", ACK, (peer.organization,peer.device,bytes.fromhex(peer.fingerprint),peer.expires,UUID(value["command_id"])))

    def invoke(self, task):
        return call(self.port, task[0], "manual_63_direct", *task[1:])

    def command(self, value):
        return rows(self.f, "SELECT * FROM faceaccess.gate_command WHERE organization_id=%s AND command_id=%s",
                    self.f.org,value["command_id"])[0]

    def receipts(self, action, request):
        return rows(self.f, "SELECT * FROM faceaccess.audit_log WHERE organization_id=%s AND action=%s AND request_id=%s",
                    self.f.org,action,request)

    def http(self, request, *, token=None, status=200):
        if token is None:
            return self.f.call(PATH,status,**request)
        return self.f.call(PATH,status,bearer=token,**request)


def focused(c):
    f = c.f
    for operation in OPERATIONS:
        request = c.request(operation)
        result = c.http(request)
        require(set(result) == {"command_id","status","expires_at"} and result["status"] == "PENDING", "Unbounded command response")
        command = c.command(result)
        require((command["device_id"],command["access_point_id"],command["requested_by"],command["source"],
                 command["command_type"],command["reason_code"]) ==
                (c.controller.device,c.point,c.actor,"MANUAL",operation,request["reason"]), "Incorrect command binding")
        require(all(command[k] is None for k in ("face_data_id","biometric_consent_id","face_template_revision",
                    "password_credential_id","access_log_id")) and command["operator_session_id"] is not None
                and timedelta(0)<command["expires_at"]-command["requested_at"]<=timedelta(seconds=2), "Manual proof or deadline differs")
        require(c.invoke(c.ack_call(result)) == "ACKNOWLEDGED", "Manual operation did not acknowledge")
        replay = c.http(request)
        require(replay == (result | {"status":"ACKNOWLEDGED"}), "Same request did not return recorded state")
        audit = c.receipts("step63_manual_queued", request["request_id"])
        require(len(audit) == 1 and audit[0]["actor_user_id"] == c.actor and audit[0]["target_id"] == command["gate_command_id"]
                and audit[0]["metadata"]["reason"] == request["reason"], "Incorrect protected authorization audit")

    missing = c.request()
    del missing["reason"]
    for invalid in (missing,c.request(reason="SECURE_AREA"),c.request(reason="free text"),c.request(access_point_id="1"),
                    c.request(request_id=str(UUID(int=0))), c.request(controller_id=c.controller.device)):
        c.http(invalid,status=422)
    c.http(c.request(organization=f.foreign.organization_id),status=403)
    c.http(c.request(access_point_id=c.point+10000),status=403)
    c.http(c.request(access_point_id=c.other_point),status=403)
    c.http(c.request(),token="malformed",status=403)
    binding, token = c.session()
    original = c.request("STOP")
    result = c.http(original)
    c.http(original,token=token,status=403)
    c.http(original | {"reason":"OPERATOR_SAFETY_CHECK"},status=403)
    c.http(original | {"access_point_id":c.other_point},status=403)
    c.http(original | {"operation":"CLOSE","reason":"SECURE_AREA"},status=403)
    require(c.invoke(c.ack_call(result,c.other)) is None and c.invoke(c.ack_call(result,c.camera)) is None
            and c.invoke(c.ack_call(result,replace(c.controller,organization=f.foreign.organization_id))) is None,
            "A substituted controller, point or tenant saw command state")
    wrong_actor = (binding[0],binding[1],c.actor+10000,binding[3])
    require(c.invoke(c.create_call(wrong_actor,c.request())) is None, "Changed actor passed the session binding")
    require(c.invoke(c.create_call(binding,c.request(reason="SECURE_AREA"))) is None, "SQL bypassed operation reason validation")
    for role, sql in (("manual_gate","SELECT * FROM faceaccess.auth_session"),
                      ("manual_gate","INSERT INTO faceaccess.gate_command DEFAULT VALUES"),
                      ("manual_gate","SELECT faceaccess_api.acknowledge_simulated_manual(1,1,NULL,now(),NULL)"),
                      ("gate_simulator","SELECT faceaccess_api.acknowledge_simulated_manual(1,1,NULL,now(),NULL)"),
                      ("manual_gate_simulator","SELECT faceaccess_api.acknowledge_simulated_open(1,1,NULL,now(),NULL)"),
                      ("manual_gate_simulator","UPDATE faceaccess.gate_command SET status='ACKNOWLEDGED'"),
                      ("manual_gate_simulator","SET ROLE faceaccess_manual_gate_owner")):
        permission_denied(c.port,role,sql)
    for role, routine in (("manual_gate",CREATE),("manual_gate_simulator",ACK)):
        effective = rows(f,"""SELECT proname FROM pg_proc WHERE pronamespace='faceaccess_api'::regnamespace
            AND has_function_privilege(%s,oid,'EXECUTE')""",SERVICE_LOGINS[role])
        require(effective == [{"proname":routine}],"Manual service routine allowlist differed")

    request = c.request()
    previous = rows(f,"SELECT count(*) AS n FROM faceaccess.gate_command WHERE organization_id=%s",f.org)
    with audit_failure(f.observer,"step63_manual_queued"):
        c.http(request,status=503)
    require(not c.receipts("step63_manual_queued",request["request_id"])
            and rows(f,"SELECT count(*) AS n FROM faceaccess.gate_command WHERE organization_id=%s",f.org) == previous,
            "Failed audit left a command or request receipt")
    require(c.http(request)["status"] == "PENDING", "Known rollback consumed the request")
    with audit_failure(f.observer,"step63_manual_ack"):
        value = c.http(c.request("STOP"))
        try:
            c.invoke(c.ack_call(value))
        except psycopg.Error as error:
            require(error.sqlstate == "P0001", "Unexpected simulator rollback error")
        else:
            raise AssertionError("Injected acknowledgement failure was ignored")
    require(c.command(value)["status"] == "PENDING" and not c.receipts("step63_manual_ack",value["command_id"]),
            "Audit rollback partially acknowledged a command")

    value = c.http(c.request("CLOSE"))
    f.request("logout",{"organization":f.org},cookie=f.refresh,status=204)
    require(c.command(value)["status"] == "CANCELLED" and c.command(value)["operator_session_id"] is None,
            "Operator logout did not cancel the pending close")
    claims = jwt.decode(f.token,options={"verify_signature":False})
    require(c.invoke(c.create_call((f.org,int(claims["sid"]),c.actor,claims["exp"]),c.request())) is None,
            "Logged-out operator retained command authority")

    print("63 focused passed: protected HTTPS commands, typed reasons, isolation, ACLs and audit rollback", flush=True)


def expiry_and_replay(c):
    f = c.f
    binding, _ = c.session()
    request = c.request()
    create = c.create_call(binding,request)
    first, replay = race(f,c.port,create,create)
    require(first == replay and len(c.receipts("step63_manual_queued",request["request_id"])) == 1,
            "Concurrent requests created multiple commands")
    ack = c.ack_call(first)
    require(race(f,c.port,ack,ack) == ("ACKNOWLEDGED","ACKNOWLEDGED")
            and len(c.receipts("step63_manual_ack",first["command_id"])) == 1,
            "Concurrent ACK did not preserve one transition")

    binding, _ = c.session(age=300)
    require(c.invoke(c.create_call(binding,c.request())) is None,"MFA at the five-minute boundary was accepted")
    for limits in (dict(age=298.8),dict(idle=1.2),dict(absolute=1.2,idle=1.2),dict(jwt_age=2)):
        binding, _ = c.session(**limits)
        value = c.invoke(c.create_call(binding,c.request()))
        require(value is not None,"An otherwise eligible short-lived operator could not create a command")
        command = c.command(value)
        session = rows(f,"""SELECT least(to_timestamp(%s),expires_at,idle_expires_at,mfa_verified_at+interval '5 minutes') AS cutoff
            FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s""",binding[3],f.org,binding[1])[0]["cutoff"]
        require(command["expires_at"] == session,"Command outlived the earliest session, JWT or MFA deadline")

    binding, _ = c.session(age=298.5)
    create = c.create_call(binding,c.request())
    boundary = rows(f,"SELECT mfa_verified_at+interval '5 minutes' AS cutoff FROM faceaccess.auth_session WHERE session_id=%s",
                    binding[1])[0]["cutoff"]
    for task, cutoff, expected in (
        (create,boundary,None),
        (None,None,"EXPIRED"),
    ):
        if task is None:
            active, _ = c.session()
            replay_request = c.request("CLOSE")
            value = c.invoke(c.create_call(active,replay_request))
            task, cutoff = c.ack_call(value), c.command(value)["expires_at"]
        with ThreadPoolExecutor(max_workers=1) as executor, f.observer.transaction():
            f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)",(f.org,))
            pending = executor.submit(call,c.port,task[0],"manual63_expiry",*task[1:])
            wait_for_advisory(f,"manual63_expiry")
            require(rows(f,"SELECT clock_timestamp()<%s AS live",cutoff)[0]["live"],"Expiry preceded the observed wait")
            f.observer.execute("SELECT pg_sleep(greatest(0,extract(epoch FROM %s-clock_timestamp())))",(cutoff,))
        require(pending.result(timeout=5) == expected,"Command crossed the half-open cutoff during an advisory wait")
    require(c.command(value)["operator_session_id"] is None,"Expired command retained live session proof")
    require(c.invoke(c.create_call(active,replay_request)) == (value | {"status":"EXPIRED"}),
            "Expired request did not return its original command")


def revoke_order(c, change_authority, *, ack_first):
    f = c.f
    binding, _ = c.session()
    value = c.invoke(c.create_call(binding,c.request("STOP")))
    ack = c.ack_call(value)

    def mutate(label):
        with connect(c.port,c.admin,label) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s::bigint)",(f.org,))
            conn.execute("SELECT faceaccess.set_tenant_context(%s)",(f.org,))
            change_authority(conn,binding[1])

    with ThreadPoolExecutor(max_workers=1) as executor:
        if ack_first:
            with connect(c.port,SERVICE_LOGINS[ack[0]],"manual63_ack_leader") as leader:
                require(api(leader,ack[1],ack[2])[ACK] == "ACKNOWLEDGED","Acknowledgement did not stage")
                pending = executor.submit(mutate,"manual63_revoke_waiter")
                wait_for_advisory(f,"manual63_revoke_waiter")
            pending.result(timeout=6)
        else:
            with connect(c.port,c.admin,"manual63_revoke_leader") as leader:
                leader.execute("SELECT pg_advisory_xact_lock(%s::bigint)",(f.org,))
                leader.execute("SELECT faceaccess.set_tenant_context(%s)",(f.org,))
                change_authority(leader,binding[1])
                pending = executor.submit(call,c.port,ack[0],"manual63_ack_waiter",*ack[1:])
                wait_for_advisory(f,"manual63_ack_waiter")
            require(pending.result(timeout=6) == "CANCELLED","Revocation-first acknowledgement escaped")
    command = c.command(value)
    require(command["status"] == ("ACKNOWLEDGED" if ack_first else "CANCELLED"),"Committed lifecycle ordering differed")
    require(ack_first or command["operator_session_id"] is None,"Cancelled command retained session proof")
    require(c.invoke(c.create_call(binding,c.request())) is None,"Revoked authority could create a new command")


def revocation(c):
    f = c.f
    revocations = (
        ("SELECT faceaccess_auth_internal.revoke_admin_session(%s,%s,'logout',clock_timestamp())",None),
        ("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code='manual_gate_control'",
         "INSERT INTO faceaccess.role_capability(organization_id,role_id,capability_code) VALUES(%s,%s,'manual_gate_control')"),
        ("UPDATE faceaccess.app_user SET is_active=false WHERE organization_id=%s AND user_id=%s",
         "UPDATE faceaccess.app_user SET is_active=true WHERE organization_id=%s AND user_id=%s"),
    )
    for (query,restore), identity in zip(revocations,(None,f.roles["Administrator"],c.actor),strict=True):
        for first in (False,True):
            revoke_order(c,lambda conn,sid:conn.execute(query,(f.org,sid if identity is None else identity)),ack_first=first)
            if restore is not None:
                f.observer.execute(restore,(f.org,identity))


def failure_recovery(c, admin, pg_bin):
    f = c.f
    binding, token = c.session()
    command = c.request("STOP")

    class LostReply:
        result = None

        def call(self, *args, **kwargs):
            answer = f.clients["manual_gate"].call(*args, **kwargs)
            if self.result is None:
                self.result = answer
                raise VerificationUnavailable("Synthetic loss after commit")
            return answer

    proxy = LostReply()
    origin, context = f.stack.enter_context(tls_server(partial(create_administrator_app,**(f.clients | {"manual_gate":proxy})),f.root))
    f.now[0] += 300
    post(origin,context,PATH,{"organization":f.org,**command},token=token,status=503)
    require(proxy.result is not None,"Lost response did not follow commit")
    f.now[0] += 300
    replay,_ = post(origin,context,PATH,{"organization":f.org,**command},token=token,status=200)
    require(replay["command_id"] == proxy.result["command_id"]
            and len(c.receipts("step63_manual_queued",command["request_id"])) == 1,"Lost response created another command")

    command = c.request()
    change_db(c.port,admin,pg_bin,f.directory,lambda:c.http(command,token=token,status=503))
    f.observer = f.stack.enter_context(connect(c.port,admin,"manual63_recovery_observer",autocommit=True))
    require(c.http(command,token=token)["status"] == "PENDING","Fresh request failed after database restart")

    f.manual_gate_channel.close()
    c.http(c.request(),token=token,status=503)
    worker,_ = start_worker(f.stack,c.port,"manual_gate",f.limiter)
    origin, context = f.stack.enter_context(tls_server(partial(create_administrator_app,
        **(f.clients | {"manual_gate":PrivateClient(worker)})),f.root))
    f.now[0] += 300
    fresh,_ = post(origin,context,PATH,{"organization":f.org,**c.request()},token=token,status=200)
    require(fresh["status"] == "PENDING","Replacement worker failed")
    require(c.invoke(c.create_call(binding,c.request())) is not None,"Original session did not survive authorized recovery")


def run(port, admin, pg_bin):
    SERVICE_LOGINS["manual_gate_simulator"] = "fa_step43_manual_gate_simulator"
    SERVICE_LOGINS["gate_simulator"] = "fa_step43_gate_simulator"
    with api_fixture(port,admin,facilities=True,devices=True,manual_gate=True) as f:
        c = ManualFixture(f,port,admin)
        baseline = rows(f,"SELECT count(*) AS n FROM faceaccess.access_log")
        focused(c)
        expiry_and_replay(c)
        failure_recovery(c,admin,pg_bin)
        revocation(c)
        require(rows(f,"SELECT count(*) AS n FROM faceaccess.access_log") == baseline
                and rows(f,"SELECT count(*) AS n FROM faceaccess.gate_event") == [{"n":0}],"Simulator modified automatic history or physical events")
    print("63 consolidated passed: concurrency, exact deadlines, revocation orderings, replay and recovery",flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]),sys.argv[2],sys.argv[3])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error,psycopg.Error):
            print(f"Step 63 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})",file=sys.stderr)
        else:
            print(str(error) if isinstance(error,AssertionError) else type(error).__name__,file=sys.stderr)
        sys.exit(1)
