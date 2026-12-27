"""Crash the real isolated poller at committed boundaries, using disposable local providers."""

import hmac
import json
import multiprocessing as mp
import time
from contextlib import ExitStack, contextmanager
from uuid import uuid4
from urllib.request import Request, urlopen

from activation_concurrency import require
from activation_runtime_integration import process, worker_options
from backend.contact_custody import contact_key_provider
from backend.initial_admin_activation import ActivationDatabase
from backend.notification_delivery import create_local_receipt_app, run_notification_delivery, run_notification_receipts
from biometric_management_smoke import rows
from notification_provider_workflow_acceptance import provider_fixture
from user_management_api_smoke import tls_server


def paused_worker(options, routes, custody, receipts, stop, stage, reached):
    import backend.notification_delivery as module

    class ObservedDatabase(ActivationDatabase):
        def call(self, routine, *args):
            if stage == "accepted" and routine == "finish_notification" and args[3] == "ACCEPTED":
                reached.set()
                time.sleep(120)
            result = super().call(routine, *args)
            if stage == "claimed" and routine == "claim_notification" and result is not None:
                reached.set()
                time.sleep(120)
            return result

    module.ActivationDatabase = ObservedDatabase
    module.run_notification_delivery(options, routes, custody, receipts, stop, interval=.25)


@contextmanager
def poller(n, port, label, stage=None):
    context = mp.get_context("spawn")
    stop, reached = context.Event(), context.Event()
    options = worker_options(port, "notify_delivery", label)
    contact, key_peer = context.Pipe()
    receipt, receipt_peer = context.Pipe()
    with ExitStack() as stack:
        for connection in (contact,key_peer,receipt,receipt_peer):
            stack.callback(connection.close)
        stack.enter_context(process(contact_key_provider, (key_peer,n.f.key,n.f.key_ref), {"open_only": True}))
        stack.enter_context(process(run_notification_receipts, (receipt_peer,worker_options(port,"notify_receipts",label))))
        args = (options,{n.f.org:n.routes},contact,receipt,stop)
        child = stack.enter_context(process(paused_worker if stage else run_notification_delivery,
                                            (*args,stage,reached) if stage else args,
                                            {} if stage else {"interval":.25}))
        try:
            yield child, reached
        finally:
            if child.is_alive():
                stop.set()


def wait_for(condition, message, timeout=10):
    deadline = time.monotonic()+timeout
    while time.monotonic()<deadline:
        result=condition()
        if result:
            return result
        time.sleep(.1)
    raise AssertionError(message)


def job(n, event, expected=None, *, attempts=None):
    record = rows(n.f, """SELECT notification_id,status,last_error_code,claim_id,claimed_until,attempt_count,
        next_attempt_at,idempotency_key,provider_message_id,clock_timestamp() AS now
        FROM faceaccess.notification WHERE organization_id=%s AND access_log_id=%s""",n.f.org,event)
    if record and (expected is None or record[0]["status"]==expected):
        return record[0] if attempts is None or record[0]["attempt_count"]==attempts else None
    return None


def kill_at(child, reached):
    require(reached.wait(10), "Worker did not reach the requested durable boundary")
    child.terminate()
    child.join(5)
    require(not child.is_alive() and child.exitcode not in (None,0), "Worker did not terminate abruptly")


def verify_worker_recovery(port, admin):
    with provider_fixture(port,admin) as a, provider_fixture(port,admin) as b:
        first, other = a.configure(0,("WHATSAPP",)), b.configure(1,("EMAIL",))
        event = a.source(first)
        with poller(a,port,"111_claim","claimed") as (worker,reached):
            kill_at(worker,reached)
            abandoned = job(a,event,"PROCESSING")
            require(abandoned and abandoned["attempt_count"]==0 and not a.wa.calls,
                    "Unprepared claim reached the provider")
        with poller(a,port,"111_recover"), poller(b,port,"111_independent"):
            other_event = b.source(other)
            wait_for(lambda:job(b,other_event,"SENT"),"Other tenant stalled")
            before = job(a,event,"PROCESSING")
            require(before and before["claimed_until"]>before["now"] and not a.wa.calls,
                    "Worker retried before the original 30-second lease expired")
            sent = wait_for(lambda:job(a,event,"SENT"),"Expired unprepared claim did not recover",timeout=38)
            require(sent["now"]>=abandoned["claimed_until"] and sent["attempt_count"]==1
                    and len(a.wa.calls)==len(b.smtp.received)==1,"Recovery duplicated or crossed delivery")
            require(a.call("prepare_notification",sent["notification_id"],abandoned["claim_id"],"fixture-email","fixture-wa") is None
                    and a.call("finish_notification",sent["notification_id"],abandoned["claim_id"],"ACCEPTED","wamid.stale") is None,
                    "Stale worker modified the completed handoff")

        accepted_event = a.source(first)
        with poller(a,port,"111_handoff","accepted") as (worker,reached):
            kill_at(worker,reached)
            accepted = job(a,accepted_event,"PROCESSING")
            require(accepted and accepted["attempt_count"]==1 and accepted["last_error_code"]=="HANDOFF_STARTED"
                    and len(a.wa.calls)==2,"Worker stopped outside the acknowledged-provider boundary")
        a.f.observer.execute("""UPDATE faceaccess.notification SET claimed_until=created_at+interval '1 microsecond'
            WHERE organization_id=%s AND notification_id=%s""",(a.f.org,accepted["notification_id"]))
        with poller(a,port,"111_after_handoff"):
            uncertain = wait_for(lambda:job(a,accepted_event,"FAILED"),"Uncertain handoff was not fenced")
            require(uncertain["last_error_code"]=="OUTCOME_UNKNOWN" and len(a.wa.calls)==2,"Recovered worker resent")
            key=uuid4().bytes
            with tls_server(lambda _:create_local_receipt_app({"fixture-wa":(a.f.org,"WHATSAPP",key)},a.receipts),
                            a.f.root) as (origin,ctx):
                body=json.dumps(dict(correlation=accepted["idempotency_key"],message_id=f"{a.wa.message_prefix}.2",
                                     event_id="local-recovery",status="DELIVERED")).encode()
                signature="sha256="+hmac.digest(key,body,"sha256").hex()
                def receipt():
                    req=Request(origin+"/notification-receipts/fixture-wa",body,{"X-Hub-Signature-256":signature})
                    with urlopen(req,context=ctx,timeout=5) as response:
                        return json.load(response)
                require(receipt()=={"recorded":True} and receipt()=={"recorded":False}
                        and job(a,accepted_event,"DELIVERED") and len(a.wa.calls)==2,"Reconciliation duplicated delivery")

            a.wa.status=429
            limited=a.source(first)
            for attempt,delay in ((1,60),(2,300)):
                pending=wait_for(lambda:job(a,limited,"RETRY",attempts=attempt),"Definite refusal did not schedule retry")
                seconds=(pending["next_attempt_at"]-pending["now"]).total_seconds()
                require(pending["attempt_count"]==attempt and delay-4<seconds<=delay,"Unexpected retry schedule")
                count=len(a.wa.calls)
                time.sleep(.55)
                require(len(a.wa.calls)==count and job(a,limited,"RETRY"),"Delivery attempted before due time")
                a.make_retry_due(pending)
            failed=wait_for(lambda:job(a,limited,"FAILED"),"Retry budget did not close")
            require(failed["attempt_count"]==3 and failed["next_attempt_at"] is None
                    and len(a.wa.calls)==5,"Retry exhaustion allowed another handoff")
    print("111 passed: two killed pollers, actual lease expiration, stale claims, signed reconciliation and retry limits",flush=True)
