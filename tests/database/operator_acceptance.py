"""Only used with the verified disposable cluster and synthetic custody."""
import base64
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pyotp
from activation_concurrency import connect, require
from administrator_login_acceptance import audit_failure
from administrator_login_smoke import post
from role_administration_smoke import permission_denied
from biometric_management_smoke import rows
from backend.activation_crypto import create_password_hash, new_token, seal_factor, totp_counter
from backend.administrator_auth import AdminTokens
from backend.operator_access import OperatorTokens


def provision_operator(observer, org, role, custody, index):
    # Independent synthetic setup. Never expose setup authority to a browser or service login.
    username = "desk" + str(index)
    password = "Local operator " + new_token()
    with observer.transaction():
        user = observer.execute("""INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
            VALUES (%s,%s,'Synthetic','Operator',%s,now()) RETURNING user_id""", (org,role,username)).fetchone()["user_id"]
        factor = uuid4()
        seed, envelope, ref = seal_factor(custody, org, user, factor)
        otp = pyotp.TOTP(base64.b32encode(seed).decode("ascii"))
        now = time.time()
        counter = int(now)//30-1
        require(totp_counter(seed, otp.generate_otp(counter), now) == counter, "Setup proof failed")
        pid = observer.execute("""INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,secret_hash)
            VALUES(%s,%s,'PASSWORD',%s) RETURNING credential_id""", (org,user,create_password_hash(password))).fetchone()["credential_id"]
        fid = observer.execute("""INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,
            mfa_secret_encrypted,mfa_key_ref,mfa_factor_id,mfa_enrolled_at,mfa_last_counter,last_used_at)
            VALUES(%s,%s,'TOTP',%s,%s,%s,now(),%s,now()) RETURNING credential_id""",
            (org,user,envelope,ref,factor,counter)).fetchone()["credential_id"]
        observer.execute("""INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,
            request_id,metadata) VALUES (%s,'SYSTEM','op120_setup','app_user',%s,'SUCCESS',gen_random_uuid(),
            jsonb_build_object('purpose','operator','role',%s::bigint,'password_id',%s::bigint,'factor_id',%s::bigint,
                'profile','UTF8_NFC_V1'))""",(org,user,role,pid,fid))
    return SimpleNamespace(user=user, username=username, password=password, otp=otp, factor=fid)


def verify_operator(f, fixture, port, admin, browser):
    org = f.org
    now = datetime.now(timezone.utc)
    window = dict(from_at=(now-timedelta(hours=1)).isoformat(), to_at=(now+timedelta(minutes=1)).isoformat())
    rows(f, """INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
        location_time_zone,result,reason_code,authentication_method,liveness_result)
        SELECT %s,%s,%s,gen_random_uuid(),%s,'UTC','GRANTED','EFFECTIVE_PERMISSION','PASSWORD','NOT_APPLICABLE'
        FROM generate_series(1,51) RETURNING access_log_id""", org, f.subject.user_id, fixture.point, now)
    def call(path, status=200, token=None, **body):
        f.now[0] += 300
        data,cookie = post(f.origin,f.context,path,{"organization":org, **body},operator=True,status=status,token=token)
        require(not cookie and (status<400 or data=={"status":"denied"}),"Unsafe operator response")
        return data

    def count(action):
        return rows(f,"SELECT count(*) n FROM faceaccess.audit_log WHERE organization_id=%s AND action=%s",org,action)[0]["n"]

    def login(index, status=200, **fields):
        op = f.operators[index]
        payload = dict(username=op.username,password=op.password,code=op.otp.now())
        result = call("login",status,**(payload | fields))
        if status==200:
            access = result["access_token"]
            header = "Bearer "+access
            require(OperatorTokens(f.clients["signing_key"]).validate(header,org) is not None and
                    AdminTokens(f.clients["signing_key"]).validate(header,org) is None, "Operator token scope failed")
            return access

    def read(token, status=200, **fields):
        return call("access-history/list",status,token,**(window | fields))

    for role in ("login_password","login_mfa","login_session","history_reader"):
        permission_denied(port,role,"SELECT * FROM faceaccess.user_credential")
        permission_denied(port,role,"SELECT * FROM faceaccess.access_log")
    allowed = {"operator_password":"login_password","operator_password_result":"login_password",
               "operator_factor":"login_mfa","operator_finish":"login_mfa",
               "operator_logout":"login_session","operator_history":"history_reader"}
    grants=rows(f,"""SELECT p.proname, r.rolname FROM pg_proc p CROSS JOIN pg_roles r
        WHERE p.pronamespace='faceaccess_api'::regnamespace AND starts_with(p.proname,'operator_')
        AND starts_with(r.rolname,'fa_step43_') AND has_function_privilege(r.oid,p.oid,'EXECUTE')""")
    require(sorted((row["proname"],row["rolname"]) for row in grants)==
            sorted((path,"fa_step43_"+role) for path,role in allowed.items()),"Operator grant mismatch")
    lookalike = rows(f,"INSERT INTO faceaccess.role(organization_id,name) VALUES(%s,'Receptionist') RETURNING role_id",org)[0]["role_id"]
    f.observer.execute("INSERT INTO faceaccess.role_capability VALUES(%s,%s,'view_access_logs')",(org,lookalike))
    f.observer.execute("UPDATE faceaccess.app_user SET role_id=%s WHERE organization_id=%s AND user_id=%s",
                       (lookalike,org,f.operators[1].user))
    login(1,403)
    login(5,403,organization=f.foreign.organization_id)
    login(5,403,password="Synthetic incorrect value")
    with audit_failure(f.observer,"op120_issued"):
        login(2,503)
    require(count("op120_issued")==0,"Unaudited operator login")
    code=f.operators[2].otp.now()
    token=login(2,code=code)
    f.call("users/list",403,bearer=token)
    f.call("access-history/list",403,bearer=token,**window)
    read(f.token,403)
    read(token,403,organization=f.foreign.organization_id)
    read(token,422,from_at=(now-timedelta(days=2)).isoformat())
    first=read(token)
    cursor=first["next_cursor"]
    second=read(token,cursor=cursor)
    require(len(first["items"])==50 and len(second["items"])==1 and second["next_cursor"] is None
            and count("op120_read")==2,"Paging or receipt mismatch")
    read(token,403,cursor=cursor,result="DENIED")
    read(token,403,cursor="invalid")
    with audit_failure(f.observer,"op120_read"):
        read(token,503)
    require(count("op120_read")==2,"Read rollback failed")
    require(not read(token,result="DENIED")["items"],"Filter mismatch")
    other=login(3)
    read(other,403,cursor=cursor)
    call("logout",204,token)
    read(token,403)
    login(2,403,code=code)
    op=f.operators[3]
    with connect(port,admin,"operator_role_change") as blocker, ThreadPoolExecutor(1) as pool:
        blocker.execute("SELECT pg_advisory_xact_lock(%s)",(org,))
        blocker.execute("UPDATE faceaccess.app_user SET role_id=%s WHERE organization_id=%s AND user_id=%s",
                        (f.roles["Visitor"],org,op.user))
        pending=pool.submit(read,other,403)
        limit=time.monotonic()+0.85
        while time.monotonic()<limit:
            if rows(f,"SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted AND objid=%s",org):
                break
            time.sleep(.01)
        else:
            raise AssertionError("Missing operator lock wait")
        blocker.commit()
        pending.result()
    require(rows(f,"SELECT revoked_at IS NOT NULL AS retired FROM faceaccess.user_credential WHERE organization_id=%s AND user_id=%s",
                 org,op.user)==[{"retired":True}]*2,"Operator factors survived reassignment")
    f.observer.execute("UPDATE faceaccess.app_user SET role_id=%s WHERE organization_id=%s AND user_id=%s",
                       (f.roles["Receptionist/Operator"],org,op.user))
    read(other,403)
    login(3,403)
    expiry=login(4)
    with connect(port,admin,"operator_expiry") as blocker, ThreadPoolExecutor(1) as pool:
        blocker.execute("SELECT pg_advisory_xact_lock(%s)",(org,))
        blocker.execute("""UPDATE faceaccess.auth_session SET created_at=now()-interval '299.5 seconds',
            mfa_verified_at=now()-interval '299.5 seconds',last_seen_at=now(),expires_at=now()+interval '0.5 seconds',
            idle_expires_at=now()+interval '0.5 seconds' WHERE organization_id=%s AND user_id=%s""",(org,f.operators[4].user))
        pending=pool.submit(read,expiry,403)
        time.sleep(.25)
        waiting=rows(f,"SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted AND objid=%s",org)
        time.sleep(.35)
        blocker.commit()
        pending.result()
        require(waiting,"Missing operator expiry wait")
    active=login(5)
    read(active)
    class Unavailable:
        def call(self,*args,**kwargs):
            raise RuntimeError("Synthetic outage")
    from user_management_api_smoke import tls_server
    from functools import partial
    from backend.administrator_auth import create_administrator_app
    with tls_server(partial(create_administrator_app, **(f.clients | {"history":Unavailable()})),f.root) as (origin,context):
        response,_=post(origin,context,"access-history/list",dict(organization=org,**window),operator=True,status=503,token=active)
        require(response=={"status":"denied"},"Unsafe outage")
    f.observer.execute("UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp() WHERE organization_id=%s AND credential_id=%s",
                       (org,f.operators[5].factor))
    read(active,403)
    require(count("op120_read")==4 and count("op120_revoked")==3,"Operator revocation or read mismatch")
    grant_token=login(6)
    read(grant_token)
    role=f.roles["Receptionist/Operator"]
    f.observer.execute("DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s",(org,role))
    read(grant_token,403)
    f.observer.execute("INSERT INTO faceaccess.role_capability VALUES(%s,%s,'view_access_logs')",(org,role))
    read(grant_token,403)
    require(count("op120_revoked")==5,"Grant removal failed to retire affected sessions")
    f.now[0]+=300
    browser(f,120,scenario={"operator":True,"point":fixture.point})
    require(count("op120_read")==8 and count("op120_issued")==6,"Unexpected operator read or login")
    require(not rows(f,"""SELECT 1 FROM faceaccess.auth_session JOIN faceaccess.auth_refresh_token USING(organization_id,session_id)
        WHERE organization_id=%s AND authentication_method='OPERATOR_PASSWORD_TOTP'""",org),"Operator refresh issued")
    f.now[0]+=300
    browser(f,120,scenario={"operator":True,"point":fixture.point,"expiry":True})
    require(count("op120_read")==9 and count("op120_issued")==7,"Browser expiry receipt mismatch")

    # A valid proof consumed by the wrong purpose cannot subsequently mint an operator session.
    fresh = f.operators[8]
    def proof():
        f.now[0] += 300
        handle = f.clients["password"].call("operator_password", org=org, username=fresh.username, password=fresh.password)
        require(bool(handle), "Missing proof")
        return handle

    def reject(method, handle):
        result = f.clients["mfa"].call(method, org=org, attempt=handle, code=fresh.otp.now())
        require(result is None, "Unexpected MFA success")

    consumed = proof()
    reject("totp", consumed)
    reject("operator_totp", consumed)
    pending = proof()
    with f.observer.transaction():
        f.observer.execute("""UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp()
            WHERE organization_id=%s AND user_id=%s AND credential_type='PASSWORD'""", (org,fresh.user))
        f.observer.execute("""INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,secret_hash)
            VALUES(%s,%s,'PASSWORD',%s)""", (org,fresh.user,create_password_hash(fresh.password)))
    reject("operator_totp", pending)
    login(8,403)
    require(count("op120_issued")==7,"Credential substitution or proof replay")
    print("120 passed: operators, single-use MFA, limited history, revocations, lock waits and audit rollback",flush=True)
