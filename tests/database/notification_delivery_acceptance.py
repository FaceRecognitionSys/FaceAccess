"""Step 76 delivery through actual loopback SMTP and HTTP fixtures."""

import hmac
import json
import multiprocessing
import secrets
import socketserver
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import process, worker_options
from biometric_management_smoke import change, rows
from backend.activation_runtime import PrivateClient
from backend.contact_custody import contact_key_provider
from backend.initial_admin_activation import ActivationDatabase, ActivationTransactionError
from backend.notification_delivery import (LocalSMTP, LocalWhatsApp, NotificationDelivery, create_local_receipt_app,
                                           run_notification_delivery, run_notification_receipts)
from notification_preferences_acceptance import start
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture, tls_server


class SMTPFixture(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 isolated ESMTP\r\n")
        sender, recipient = None, None
        while line := self.rfile.readline(8192):
            command = line.lower()
            if command.startswith(b"mail from:"):
                sender = line.strip().split(b":", 1)[1]
            elif command.startswith(b"rcpt to:"):
                recipient = line.strip().split(b":", 1)[1]
            if line.startswith(b"data"):
                self.wfile.write(b"354 ready\r\n")
                message = bytearray()
                while part := self.rfile.readline(8192):
                    if part == b".\r\n":
                        break
                    message.extend(part)
                self.server.received.append(bytes(message))
                result = self.delivery_result(sender, recipient)
                if result is None:
                    return
                self.wfile.write(f"{result} isolated result\r\n".encode("ascii"))
            else:
                self.wfile.write(b"250 OK\r\n")

    def delivery_result(self, sender, recipient):
        return 250


class WhatsAppFixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        require(self.path=="/v22.0/1234/messages" and self.headers["Authorization"]=="Bearer "+self.server.token,
                "Unexpected WhatsApp isolated route")
        require(body["messaging_product"]=="whatsapp" and body["type"]=="template"
                and body["template"]["language"]=={"code":getattr(self.server,"language","en_US")}
                and body["to"].isdigit(),"Unexpected template format")
        self.server.calls.append(body)
        status=self.server.status
        if status is None:
            return
        payload=self.response_body()
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def response_body(self):
        prefix = getattr(self.server, "message_prefix", "wamid")
        return json.dumps({"messages": [{"id": f"{prefix}.{len(self.server.calls)}"}]}).encode()


@contextmanager
def running(server):
    with server:
        thread=Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(5)


def run(port, admin, provide_operator):
    for role in ("notify_delivery","notify_receipts","notify_preferences"):
        SERVICE_LOGINS[role]=f"fa_step43_{role}"
    with api_fixture(port,admin,facilities=True,subscriptions=True,login=False) as f:
        provide_operator(f)
        smtp=f.stack.enter_context(running(socketserver.ThreadingTCPServer(("127.0.0.1",0),SMTPFixture)))
        smtp.received=[]
        wa=f.stack.enter_context(running(ThreadingHTTPServer(("127.0.0.1",0),WhatsAppFixture)))
        wa.calls,wa.status,wa.token=[],200,uuid4().hex
        routes={f.org:{"EMAIL":LocalSMTP("fixture-email",smtp.server_address[1]),
                      "WHATSAPP":LocalWhatsApp("fixture-wa",wa.server_address[1],"1234","v22.0",wa.token)}}
        receipts,_=start(f,run_notification_receipts,(worker_options(port,"notify_receipts","76"),))
        custody,_=start(f,contact_key_provider,(f.key,f.key_ref),{"open_only":True})
        db=ActivationDatabase(partial(connect,port,SERVICE_LOGINS["notify_delivery"],"step76_delivery"),"notify_delivery",scalar=True)
        delivery=NotificationDelivery(db,routes,custody,receipts)

        def call(routine,*params):
            try:
                return db.call(routine,f.org,*params)
            except ActivationTransactionError as error:
                print(f"76 routine {routine} SQLSTATE {error.sqlstate}",flush=True)
                raise

        for role,sql in (("notify_delivery","SELECT * FROM faceaccess.notification"),("notify_receipts","SELECT email_encrypted FROM faceaccess.app_user"),
                         ("notify_receipts","SELECT faceaccess_api.claim_notification(1,gen_random_uuid())")):
            permission_denied(port,role,sql)
        site=change(f,"facilities/locations/create",201,name="Delivery site",address="Synthetic",time_zone="UTC")
        zone=change(f,"facilities/zones/create",201,location_id=site["location_id"],name="Delivery zone",description=None)
        point=change(f,"facilities/access-points/create",201,zone_id=zone["zone_id"],name="Delivery gate",type="GATE")["access_point_id"]
        person=[]
        for index,channels in enumerate((("EMAIL",),("WHATSAPP",),("EMAIL","WHATSAPP"),())):
            profile=change(f,"users/create",201,role_id=f.roles["Visitor"],first_name="Synthetic",last_name="Delivery",username=f"delivery-{index}")
            uid=profile["user_id"]
            person.append(uid)
            for channel,destination in (("EMAIL",f"delivery{index}@example.invalid"),("WHATSAPP",f"+1202555015{index}")):
                profile=change(f,"users/contact/write",user_id=uid,channel=channel,value=destination,expected_updated_at=profile["updated_at"])
            f.observer.execute("""UPDATE faceaccess.app_user SET email_verified_at=clock_timestamp(),phone_verified_at=clock_timestamp()
                WHERE organization_id=%s AND user_id=%s""",(f.org,uid))
            for channel in channels:
                f.observer.execute("""INSERT INTO faceaccess.notification_preference(organization_id,user_id,channel,event_type,is_enabled,
                    opt_in_at,consent_revision,policy_version,updated_at)
                    VALUES(%s,%s,%s,'ACCESS_GRANTED',true,clock_timestamp()-interval '2 days',1,'notifications-isolated-v1',clock_timestamp())""",
                    (f.org,uid,channel))

        def decision(uid,result="GRANTED",reason="EFFECTIVE_PERMISSION",liveness="NOT_APPLICABLE"):
            return rows(f,"""INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,request_id,occurred_at,
                location_time_zone,result,reason_code,authentication_method,liveness_result)
                VALUES(%s,%s,%s,gen_random_uuid(),clock_timestamp(),'UTC',%s,%s,%s,%s) RETURNING access_log_id""",
                f.org,uid,point,result,reason,"FACE" if liveness!="NOT_APPLICABLE" else "PASSWORD",liveness)[0]["access_log_id"]
        for uid in person:
            decision(uid)
        route_pair=("fixture-email","fixture-wa")
        require(call("generate_notifications",*route_pair)=={"inserted":4} and
                call("generate_notifications",*route_pair)=={"inserted":0},"Channel preferences or occurrence deduplication failed")
        with ThreadPoolExecutor(max_workers=2) as pool:
            claims=list(pool.map(lambda _: (claim:=uuid4(),call("claim_notification",claim)),range(2)))
        require(len({item["notification_id"] for _,item in claims})==2,"Concurrent claims did not isolate jobs")
        for claim,item in claims:
            f.observer.execute("""UPDATE faceaccess.notification SET claimed_until=created_at+interval '1 microsecond'
                WHERE organization_id=%s AND notification_id=%s""",(f.org,item["notification_id"]))
            require(call("prepare_notification",item["notification_id"],claim,*route_pair) is None,"Expired claim reached provider")
        require(delivery.tick(f.org)==4 and len(wa.calls)==len(smtp.received)==2,"Providers did not receive exact eligible combinations")
        require(all(b"access request was granted" in item for item in smtp.received),
                "SMTP content differed")

        # Retry only a definite refusal. A disconnected accepted submission stays unknown until a signed receipt.
        wa.status=429
        second=decision(person[1])
        delivery.tick(f.org)
        retry=rows(f,"SELECT * FROM faceaccess.notification WHERE organization_id=%s AND access_log_id=%s",f.org,second)[0]
        require(retry["status"]=="RETRY" and retry["attempt_count"]==1
                and 50<(retry["next_attempt_at"]-retry["created_at"]).total_seconds()<70,"First backoff differed")
        f.observer.execute("UPDATE faceaccess.notification SET next_attempt_at=created_at WHERE organization_id=%s AND notification_id=%s",
                           (f.org,retry["notification_id"]))
        delivery.tick(f.org)
        scheduled=rows(f,"SELECT next_attempt_at,created_at FROM faceaccess.notification WHERE organization_id=%s AND notification_id=%s",
                       f.org,retry["notification_id"])[0]
        require(290<(scheduled["next_attempt_at"]-scheduled["created_at"]).total_seconds()<320,"Second backoff differed")
        f.observer.execute("UPDATE faceaccess.notification SET next_attempt_at=created_at WHERE organization_id=%s AND notification_id=%s",
                           (f.org,retry["notification_id"]))
        wa.status=None
        delivery.tick(f.org)
        calls=len(wa.calls)
        unknown=rows(f,"SELECT status,last_error_code,attempt_count,idempotency_key FROM faceaccess.notification WHERE organization_id=%s AND notification_id=%s",
                     f.org,retry["notification_id"])[0]
        require((unknown["status"],unknown["last_error_code"],unknown["attempt_count"])==("FAILED","OUTCOME_UNKNOWN",3)
                and delivery.tick(f.org)==0 and len(wa.calls)==calls,"Uncertain acceptance caused a second handoff")
        key=uuid4().bytes
        config={"fixture-wa":(f.org,"WHATSAPP",key),"foreign-wa":(f.foreign.organization_id,"WHATSAPP",key)}
        with tls_server(lambda _:create_local_receipt_app(config,receipts),f.root) as (origin,context):
            def receipt(route,status,event,expected=200,authenticated=True):
                body=json.dumps({"correlation":unknown["idempotency_key"],"message_id":"wamid.local","event_id":event,"status":status}).encode()
                signature=hmac.digest(key,body,"sha256").hex() if authenticated else "0"*64
                request=Request(f"{origin}/notification-receipts/{route}",body,{"X-Hub-Signature-256":"sha256="+signature})
                try:
                    response=urlopen(request,context=context,timeout=8)
                except HTTPError as denied:
                    response=denied
                with response:
                    require(response.status==expected,f"Receipt expected {expected}, got {response.status}")
                    return json.load(response) if expected==200 else None
            receipt("fixture-wa","DELIVERED","one",403,authenticated=False)
            receipt("foreign-wa","DELIVERED","one",403)
            require(receipt("fixture-wa","DELIVERED","one")=={"recorded":True},"Verified delivery was rejected")
            require(receipt("fixture-wa","DELIVERED","one")=={"recorded":False},"Duplicate receipt was recorded")
            receipt("fixture-wa","SENT","older")
        require(rows(f,"SELECT status FROM faceaccess.notification WHERE organization_id=%s AND notification_id=%s",
                     f.org,retry["notification_id"])==[{"status":"DELIVERED"}],"Reordered receipt regressed delivery")

        # Opt out after the durable handoff boundary. Record evidence without reopening the cancelled job.
        tracked=decision(person[0])
        call("generate_notifications",*route_pair)
        claim=uuid4()
        job=call("claim_notification",claim)["notification_id"]
        prepared=call("prepare_notification",job,claim,*route_pair)
        require(prepared is not None,"Expected handoff was not staged")
        with connect(port,SERVICE_LOGINS["notify_preferences"],"step76_optout") as conn:
            until=conn.execute("SELECT clock_timestamp()+interval '1 minute' AS due").fetchone()["due"]
            require(api(conn,"change_notification_preference",(f.org,person[0],until,uuid4(),"EMAIL","ACCESS_GRANTED",1,False))
                    =={"change_notification_preference":{"revision":2}},"Opt-out did not serialize")
        require(call("finish_notification",job,claim,"ACCEPTED","local-inflight") is None,"Stale worker changed a cancelled job")
        require(receipts.call("receipt",org=f.org,channel="EMAIL",route="fixture-email",occurrence=prepared["correlation"],
            message="local-inflight",event="provider:"+"1"*64,status="ACCEPTED")=={"recorded":True},"In-flight receipt was lost")
        require(rows(f,"SELECT status FROM faceaccess.notification WHERE organization_id=%s AND access_log_id=%s",f.org,tracked)
                ==[{"status":"CANCELLED"}],"In-flight receipt reopened the cancelled job")

        for event in ("SUBSCRIPTION_EXPIRING","SUBSCRIPTION_EXPIRED","SUBSCRIPTION_RENEWED","ACCESS_DENIED"):
            f.observer.execute("""INSERT INTO faceaccess.notification_preference(organization_id,user_id,channel,event_type,is_enabled,
                opt_in_at,consent_revision,policy_version,updated_at) VALUES(%s,%s,'EMAIL',%s,true,
                clock_timestamp()-interval '2 days',1,'notifications-isolated-v1',clock_timestamp())""",(f.org,person[0],event))
        for event in ("SUSPICIOUS_ACCESS","SPOOFING_DETECTED","GATE_FAULT"):
            f.observer.execute("""INSERT INTO faceaccess.notification_preference(organization_id,user_id,channel,event_type,is_enabled,
                opt_in_at,consent_revision,policy_version,updated_at) VALUES(%s,%s,'EMAIL',%s,true,
                clock_timestamp()-interval '2 days',1,'notifications-isolated-v1',clock_timestamp())""",(f.org,f.subject.user_id,event))
        # The administrator identity itself is protected in People; seed only a synthetic encrypted destination for this fixture.
        reference=f.key_ref.encode("ascii")
        nonce=secrets.token_bytes(12)
        aad=f"FA_CONTACT_V1|{f.org}|{f.subject.user_id}|EMAIL|".encode("ascii")+reference
        envelope=bytes((1,len(reference)))+reference+nonce+AESGCM(f.key).encrypt(nonce,b"alert@example.invalid",aad)
        f.observer.execute("""UPDATE faceaccess.app_user SET email_encrypted=%s,email_verified_at=clock_timestamp()
            WHERE organization_id=%s AND user_id=%s""",(envelope,f.org,f.subject.user_id))
        plans=[change(f,"access-plans/create",201,name=name,duration_days=None,description=None,price=None,currency_code=None)
               for name in ("Renewal","Upcoming","Expired")]
        term=change(f,"subscriptions/create",201,user_id=person[0],plan_id=plans[0]["plan_id"])
        change(f,"subscriptions/renew",201,user_access_plan_id=term["user_access_plan_id"],expected_updated_at=term["updated_at"],
               close_open_term=True,end_at=(datetime.now(timezone.utc)+timedelta(days=7)).isoformat())
        for plan,end in zip(plans[1:],("1 hour","-1 hour")):
            f.observer.execute("""INSERT INTO faceaccess.user_access_plan(organization_id,user_id,plan_id,start_at,end_at,updated_at)
                VALUES(%s,%s,%s,clock_timestamp()-interval '3 days',clock_timestamp()+%s::interval,clock_timestamp())""",
                (f.org,person[0],plan["plan_id"],end))
        decision(person[0],"DENIED","SUSPICIOUS_ACCESS")
        decision(None,"DENIED","PRESENTATION_ATTACK","FAILED")
        f.observer.execute("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,event_id,event_type,severity,occurred_at)
            VALUES(%s,%s,gen_random_uuid(),'GATE_FAULT','WARNING',clock_timestamp())""",(f.org,point))
        expected={"SUBSCRIPTION_EXPIRING","SUBSCRIPTION_EXPIRED","SUBSCRIPTION_RENEWED","ACCESS_DENIED",
                  "SUSPICIOUS_ACCESS","SPOOFING_DETECTED","GATE_FAULT"}
        require(call("generate_notifications",*route_pair)=={"inserted":len(expected)},"Committed source mapping differed")
        jobs=rows(f,"SELECT event_type FROM faceaccess.notification WHERE organization_id=%s AND status='PENDING'",f.org)
        require({item["event_type"] for item in jobs}==expected,"Incorrect source event mapping")
        mp=multiprocessing.get_context("spawn")
        background_custody,key_peer=mp.Pipe()
        background_receipts,receipt_peer=mp.Pipe()
        for connection in (background_custody,background_receipts):
            f.stack.callback(connection.close)
        f.stack.enter_context(process(contact_key_provider,(key_peer,f.key,f.key_ref),{"open_only":True}))
        f.stack.enter_context(process(run_notification_receipts,(receipt_peer,worker_options(port,"notify_receipts","76bg"))))
        key_peer.close()
        receipt_peer.close()
        stop=mp.Event()
        before=len(smtp.received)
        child=f.stack.enter_context(process(run_notification_delivery,
            (worker_options(port,"notify_delivery","76bg"),routes,background_custody,background_receipts,stop)))
        background_custody.close()
        background_receipts.close()
        try:
            deadline=time.monotonic()+12
            while len(smtp.received)<before+len(expected):
                require(time.monotonic()<deadline and child.is_alive(),"Background notification loop did not drain committed work")
                time.sleep(.05)
        finally:
            stop.set()
            child.join(5)
        # Remove the current alert authority between enqueue and handoff.
        f.observer.execute("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,event_id,event_type,severity,occurred_at)
            VALUES(%s,%s,gen_random_uuid(),'GATE_FAULT','WARNING',clock_timestamp())""",(f.org,point))
        require(call("generate_notifications",*route_pair)=={"inserted":1},"Role-change alert fixture was not generated")
        pending=call("claim_notification",capability_claim:=uuid4())["notification_id"]
        f.observer.execute("""DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s
            AND capability_code='receive_security_alerts'""",(f.org,f.roles["Administrator"]))
        require(call("prepare_notification",pending,capability_claim,*route_pair) is None
                and rows(f,"SELECT status FROM faceaccess.notification WHERE organization_id=%s AND notification_id=%s",f.org,pending)
                ==[{"status":"CANCELLED"}],"Stale role could receive an alert")
        # Crash after the durable handoff marker. Lease recovery must never arrange a second send.
        crash_log=decision(person[1])
        call("generate_notifications",*route_pair)
        crash_claim=uuid4()
        crash_job=call("claim_notification",crash_claim)["notification_id"]
        require(call("prepare_notification",crash_job,crash_claim,*route_pair) is not None,"Crash fixture did not start")
        f.observer.execute("""UPDATE faceaccess.notification SET claimed_until=created_at+interval '1 microsecond'
            WHERE organization_id=%s AND notification_id=%s""",(f.org,crash_job))
        require(delivery.tick(f.org)==0
                and rows(f,"SELECT status,last_error_code FROM faceaccess.notification WHERE organization_id=%s AND access_log_id=%s",
                         f.org,crash_log)==[{"status":"FAILED","last_error_code":"OUTCOME_UNKNOWN"}],
                "Abandoned handoff was repeated")
        cancelled_source=decision(person[1])
        call("generate_notifications",*route_pair)
        stopped_claim=uuid4()
        cancelled_job=call("claim_notification",stopped_claim)["notification_id"]
        occurrence=rows(f,"SELECT idempotency_key FROM faceaccess.notification WHERE organization_id=%s AND access_log_id=%s",
                        f.org,cancelled_source)[0]["idempotency_key"]
        with connect(port,SERVICE_LOGINS["notify_preferences"],"step76_before_handoff") as conn:
            until=conn.execute("SELECT clock_timestamp()+interval '1 minute' AS due").fetchone()["due"]
            require(api(conn,"change_notification_preference",(f.org,person[1],until,uuid4(),"WHATSAPP","ACCESS_GRANTED",1,False))
                    =={"change_notification_preference":{"revision":2}},"Opt-out before handoff failed")
        require(call("prepare_notification",cancelled_job,stopped_claim,*route_pair) is None
                and receipts.call("receipt",org=f.org,channel="WHATSAPP",route="fixture-wa",occurrence=occurrence,
                                  message="spurious",event="provider:"+"2"*64,status="DELIVERED") is None,
                "Receipt was accepted for a cancelled job never handed off")
        print("76 passed: four channel choices, source mapping, real local providers, lease fencing, retries, sealed opt-out and signed receipts",
              flush=True)
