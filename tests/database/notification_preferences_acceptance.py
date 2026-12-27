"""Step 75 acceptance with disposable identities, custody, and a synthetic inbox."""

import json
import hashlib
import multiprocessing
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import process, worker_options
from administrator_login_acceptance import audit_failure
from biometric_management_smoke import change, rows
from backend.activation_crypto import create_password_hash, new_token
from backend.initial_admin_activation import ActivationDatabase, ActivationTransactionError
from backend.activation_runtime import HISTORY_RESPONSE_LIMIT, PrivateClient, serve
from backend.contact_custody import contact_key_provider
from backend.notification_preferences import create_notification_subject_web, run_notification_identity, run_notification_service
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture, tls_server


def inbox_worker(connection, messages):
    def receive(operation, **details):
        if operation != "challenge":
            return None
        messages.put(details)
        return True
    serve(connection, receive)


def observed_service(*args, **kwargs):
    import backend.notification_preferences as module

    class ObservedDatabase(ActivationDatabase):
        def call(self, routine, *arguments):
            try:
                return super().call(routine,*arguments)
            except ActivationTransactionError as error:
                print(f"75 routine {routine} SQLSTATE {error.sqlstate}",flush=True)
                raise

    module.ActivationDatabase=ObservedDatabase
    run_notification_service(*args,**kwargs)


def start(f, target, args, kwargs=None):
    caller, responder = multiprocessing.Pipe()
    f.stack.callback(caller.close)
    child = f.stack.enter_context(process(target, (responder, *args), kwargs))
    responder.close()
    return PrivateClient(caller, response_limit=HISTORY_RESPONSE_LIMIT), child


def post(origin, context, path, body, status, token=None, *, csrf=True):
    headers = {"Origin": origin, "Content-Type": "application/json"}
    if csrf:
        headers["X-FaceAccess-Activation"] = "1"
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request(origin + "/notifications/" + path, json.dumps(body).encode(), headers)
    try:
        response = urlopen(request, context=context, timeout=8)
    except HTTPError as denied:
        response = denied
    with response:
        if status is None:
            return response.status
        require(response.status == status, f"Notification {path} expected HTTP {status}, received {response.status}")
        return json.load(response)


def run(port, admin, *, browser, provide_operator, build, certificate_pin, lifecycle=False, checkpoint=75):
    for role in ("notify_preferences", "notify_verify", "notify_history"):
        SERVICE_LOGINS[role] = f"fa_step43_{role}"
    with api_fixture(port, admin, facilities=True, login=False) as f:
        provide_operator(f)
        uid, other = [change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                            last_name="Notification", username=name) for name in ("notify-subject", "notify-other")]
        user = uid["user_id"]
        def contact(profile, channel, destination):
            return change(f,"users/contact/write",user_id=profile["user_id"],channel=channel,value=destination,
                          expected_updated_at=profile["updated_at"])
        uid = contact(uid,"EMAIL","subject@example.invalid")
        uid = contact(uid,"WHATSAPP","+12025550141")
        phrase, other_phrase = "Local subject " + new_token(), "Local other " + new_token()
        accounts = {"subject": (f.org,user,create_password_hash(phrase)),
                    "other": (f.org,other["user_id"],create_password_hash(other_phrase))}
        channels = {f.org: ("EMAIL","WHATSAPP")}
        subject, _ = start(f,run_notification_identity,(accounts,))
        prefs, _ = start(f,observed_service,(worker_options(port,"notify_preferences","75"),"notify_preferences"),
                         dict(channels=channels))
        history, _ = start(f,observed_service,(worker_options(port,"notify_history","75"),"notify_history"))
        messages=multiprocessing.get_context("spawn").Queue()
        f.stack.callback(messages.close)
        sink, sink_peer = multiprocessing.Pipe()
        custody, custody_peer = multiprocessing.Pipe()
        f.stack.enter_context(process(inbox_worker,(sink_peer,messages)))
        f.stack.enter_context(process(contact_key_provider,(custody_peer,f.key,f.key_ref),dict(open_only=True)))
        sink_peer.close()
        custody_peer.close()
        verifier, _ = start(f,observed_service,(worker_options(port,"notify_verify","75"),"notify_verify"),
                            dict(channels=channels,inbox=sink,custody=custody))
        sink.close()
        custody.close()
        for role, sql in (("notify_preferences","SELECT email_encrypted FROM faceaccess.app_user"),
                          ("notify_verify","SELECT * FROM faceaccess.notification"),
                          ("notify_history","SELECT * FROM faceaccess.notification"),
                          ("notify_history","SET ROLE faceaccess_notify_history_owner")):
            permission_denied(port,role,sql)

        web = partial(create_notification_subject_web,build=build,identity=subject,preferences=prefs,verifier=verifier)
        with tls_server(web,f.root,export_cert=True) as (origin,cert):
            context=ssl.create_default_context(cadata=cert)
            request=partial(post,origin,context)
            request("authenticate",{"account":"subject","password":phrase},403,csrf=False)
            bearer=request("authenticate",{"account":"subject","password":phrase},200)["token"]
            other_bearer=request("authenticate",{"account":"other","password":other_phrase},200)["token"]
            request("read",{"user_id":user},422,bearer)
            with connect(port,SERVICE_LOGINS["notify_verify"],"step75_expiry") as conn:
                current=conn.execute("SELECT clock_timestamp() AS t").fetchone()["t"]
                require(api(conn,"verify_notification_destination",(f.org,user,current,uuid4(),"EMAIL",bytes(32)))
                        =={"verify_notification_destination":None},"Expired verification was accepted")
            envelope=rows(f,"SELECT email_encrypted FROM faceaccess.app_user WHERE organization_id=%s AND user_id=%s",f.org,user)[0]["email_encrypted"]
            with connect(port,SERVICE_LOGINS["notify_verify"],"step75_rollback") as conn:
                current=conn.execute("SELECT clock_timestamp()+interval '10 seconds' AS t").fetchone()["t"]
                try:
                    verified=api(conn,"verify_notification_destination",
                                 (f.org,user,current,uuid4(),"EMAIL",hashlib.sha256(envelope).digest()))
                except Exception as error:
                    # Only the database's fixed permission diagnostic is safe to show here.
                    primary=error.diag.message_primary if getattr(error,"sqlstate",None)=="42501" else "database error"
                    raise AssertionError(primary) from None
                require(verified=={"verify_notification_destination":{"verified":True}},"Restricted verifier failed")
                conn.rollback()
            def update(channel, revision, enabled, status=200, **extra):
                return request("change",dict(channel=channel,event_type="ACCESS_GRANTED",expected_revision=revision,
                    enabled=enabled,request_id=str(uuid4()),policy_version="notifications-isolated-v1")|extra,status,bearer)

            initial=request("read",{},200,bearer)["items"]
            require(len(initial)==10 and all(not item["enabled"] and not item["verified"] for item in initial),"Default preferences differed")
            update("EMAIL",0,True,403)
            update("EMAIL",0,True,403,event_type="GATE_FAULT")
            issued_at=time.monotonic()
            for channel,destination in (("EMAIL","subject@example.invalid"),("WHATSAPP","+12025550141")):
                issued=request("issue",{"channel":channel},200,bearer)
                delivery=messages.get(timeout=8)
                require(delivery["destination"]==destination and delivery["challenge_id"]==issued["challenge_id"],
                        "The exact destination did not receive the challenge")
                proof={"channel":channel,"challenge_id":issued["challenge_id"],"code":delivery["code"]}
                request("confirm",proof,403,other_bearer)
                request("confirm",proof|{"channel":"WHATSAPP" if channel=="EMAIL" else "EMAIL"},403,bearer)
                request("confirm",proof,200,bearer)
                request("confirm",proof,403,bearer)
            update("EMAIL",0,True)
            update("WHATSAPP",0,True)
            update("EMAIL",0,False,403)
            if lifecycle:
                from notification_lifecycle_acceptance import verify_consent_handoff

                verify_consent_handoff(f, port, admin, user, uid, contact, request, bearer, update,
                                       messages, history, issued_at)
                return
            update("EMAIL",1,False)
            update("WHATSAPP",1,False)
            update("EMAIL",2,True)
            site=change(f,"facilities/locations/create",201,name="Notice site",address="Synthetic",time_zone="UTC")
            zone=change(f,"facilities/zones/create",201,location_id=site["location_id"],name="Zone",description=None)
            point=change(f,"facilities/access-points/create",201,zone_id=zone["zone_id"],name="Point",type="GATE")
            log=rows(f,"""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
                location_time_zone,result,authentication_method,liveness_result)
                VALUES(%s,%s,%s,gen_random_uuid(),clock_timestamp(),'UTC','GRANTED','PASSWORD','NOT_APPLICABLE') RETURNING access_log_id""",
                f.org,user,point["access_point_id"])[0]["access_log_id"]
            f.observer.execute("""INSERT INTO faceaccess.notification(organization_id,user_id,access_log_id,channel,event_type,
                consent_revision,event_at,next_attempt_at,idempotency_key)
                SELECT %s,%s,%s,'EMAIL','ACCESS_GRANTED',3,clock_timestamp(),clock_timestamp(),gen_random_uuid()::text
                FROM generate_series(1,51)""",(f.org,user,log))
            with audit_failure(f.observer,"notification_preference_changed"):
                update("EMAIL",3,False,503)
            require(rows(f,"SELECT count(*) AS n FROM faceaccess.notification WHERE organization_id=%s AND status='PENDING'",f.org)==[{"n":51}],
                    "Audit failure partially cancelled deliveries")
            with ThreadPoolExecutor(max_workers=2) as pool:
                results=list(pool.map(lambda _: update("EMAIL",3,False,None), range(2)))
            require(sorted(results)==[200,403],"Concurrent preference revision differed")
            update("EMAIL",4,True)
            require(rows(f,"SELECT count(*) AS n FROM faceaccess.notification WHERE organization_id=%s AND status='CANCELLED'",f.org)==[{"n":51}],
                    "Opt-out or re-opt-in left old jobs sendable")
            browser(f,checkpoint,clients=f.clients|{"notification_history":history},scenario={
                "subject_origin":origin,"subject_pin":certificate_pin(cert),"phrase":phrase})
            # Verification must fail if the encrypted contact changes after challenge issuance.
            remaining=16-(time.monotonic()-issued_at)
            if remaining>0:
                time.sleep(remaining)
            issue=request("issue",{"channel":"EMAIL"},200,bearer)
            delivery=messages.get(timeout=8)
            uid=contact(uid,"EMAIL","replacement@example.invalid")
            request("confirm",{"channel":"EMAIL","code":delivery["code"],"challenge_id":issue["challenge_id"]},403,bearer)
            require(not any(item["verified"] or item["enabled"] for item in request("read",{},200,bearer)["items"]
                            if item["channel"]=="EMAIL"),"Replaced destination retained eligibility")
            if checkpoint==129:
                current=request("read",{},200,bearer)["items"]
                wa=next(x for x in current if x["event_type"]=="SUBSCRIPTION_EXPIRED" and x["channel"]=="WHATSAPP")
                require(wa["verified"] and not wa["enabled"] and wa["revision"]==2,"Independent channel revision")
                require(messages.empty(),"Unexpected challenge delivery")
                print("129 passed: contact change reset email only and retained WhatsApp verification")
        print("75 passed: actual HTTPS subject authorization, channel choices, verified destinations, locked revisions, cancellation and rollback",
              flush=True)
