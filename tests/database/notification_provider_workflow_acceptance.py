"""Acceptance of the existing isolated notification delivery and tenant boundaries."""

import hmac
import json
import socketserver
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from functools import partial
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import worker_options
from backend.activation_crypto import VerificationUnavailable
from backend.contact_custody import contact_key_provider
from backend.initial_admin_activation import ActivationDatabase
from backend.notification_delivery import (LocalSMTP, LocalWhatsApp, NotificationDelivery, create_local_receipt_app,
                                           run_notification_receipts)
from biometric_management_smoke import change, rows
from notification_delivery_acceptance import SMTPFixture, WhatsAppFixture, running
from notification_preferences_acceptance import start
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture, tls_server


class NotificationFixture:
    def __init__(self, f, port, point, *, smtp_fixture=SMTPFixture, whatsapp_fixture=WhatsAppFixture):
        for role in ("notify_delivery", "notify_receipts", "notify_preferences"):
            SERVICE_LOGINS[role] = f"fa_step43_{role}"
        self.f, self.port, self.point = f, port, point
        self.smtp = f.stack.enter_context(running(socketserver.ThreadingTCPServer(("127.0.0.1", 0), smtp_fixture)))
        self.smtp.received = []
        self.wa = f.stack.enter_context(running(ThreadingHTTPServer(("127.0.0.1", 0), whatsapp_fixture)))
        self.wa.calls, self.wa.status, self.wa.token = [], 200, uuid4().hex
        # The simulated provider route is shared across tenants in a combined run.
        self.wa.message_prefix = f"wamid.fixture.{f.org}"
        self.routes = {
            "EMAIL": LocalSMTP("fixture-email", self.smtp.server_address[1]),
            "WHATSAPP": LocalWhatsApp("fixture-wa", self.wa.server_address[1], "1234", "v22.0", self.wa.token),
        }
        self.receipts, _ = start(f, run_notification_receipts, (worker_options(port, "notify_receipts", "notifications"),))
        self.custody, _ = start(f, contact_key_provider, (f.key, f.key_ref), {"open_only": True})
        self.db = ActivationDatabase(partial(connect, port, SERVICE_LOGINS["notify_delivery"], "notify_acceptance"),
                                     "notify_delivery", scalar=True)
        self.delivery = NotificationDelivery(self.db, {f.org: self.routes}, self.custody, self.receipts)

    def call(self, routine, *params):
        return self.db.call(routine, self.f.org, *params)

    def generate(self):
        return self.call("generate_notifications", "fixture-email", "fixture-wa")

    def tick(self):
        return self.delivery.tick(self.f.org)

    def source(self, uid):
        result, = rows(self.f, """INSERT INTO faceaccess.access_log(organization_id,user_id,access_point_id,
            request_id,occurred_at,location_time_zone,result,reason_code,authentication_method,liveness_result)
            VALUES(%s,%s,%s,gen_random_uuid(),clock_timestamp(),'UTC','GRANTED','EFFECTIVE_PERMISSION',
                'PASSWORD','NOT_APPLICABLE') RETURNING access_log_id""", self.f.org, uid, self.point)
        return result["access_log_id"]

    def configure(self, index, channels, *, profile=None):
        f = self.f
        profile = profile or change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                                    last_name="Notification", username=f"notification-{index}")
        uid = profile["user_id"]
        for channel, destination in (("EMAIL", f"notify{index}@example.invalid"), ("WHATSAPP", f"+1202555015{index}")):
            profile = change(f, "users/contact/write", user_id=uid, channel=channel, value=destination,
                             expected_updated_at=profile["updated_at"])
        # Step 75 verifies the independent contact confirmation protocol. Seed its synthetic result here.
        f.observer.execute("""UPDATE faceaccess.app_user SET email_verified_at=clock_timestamp(),
            phone_verified_at=clock_timestamp() WHERE organization_id=%s AND user_id=%s""", (f.org, uid))
        for channel in channels:
            f.observer.execute("""INSERT INTO faceaccess.notification_preference(organization_id,user_id,channel,
                event_type,is_enabled,opt_in_at,consent_revision,policy_version,updated_at)
                VALUES(%s,%s,%s,'ACCESS_GRANTED',true,clock_timestamp()-interval '2 days',1,
                    'notifications-isolated-v1',clock_timestamp())""", (f.org, uid, channel))
        return uid

    def jobs(self, source):
        return {item["channel"]: item for item in rows(self.f, """SELECT channel,notification_id,status,attempt_count,
            last_error_code,idempotency_key,provider_message_id,next_attempt_at
            FROM faceaccess.notification WHERE organization_id=%s AND access_log_id=%s""", self.f.org, source)}

    def opt_out(self, uid, channel):
        with connect(self.port, SERVICE_LOGINS["notify_preferences"], "notify_opt_out") as conn:
            expiry = conn.execute("SELECT clock_timestamp()+interval '1 minute' AS expires").fetchone()["expires"]
            require(api(conn, "change_notification_preference", (self.f.org, uid, expiry, uuid4(),
                        channel, "ACCESS_GRANTED", 1, False)) == {"change_notification_preference": {"revision": 2}},
                    "Authenticated opt-out did not advance consent")

    def make_retry_due(self, job):
        self.f.observer.execute("""UPDATE faceaccess.notification SET next_attempt_at=created_at
            WHERE organization_id=%s AND notification_id=%s AND status='RETRY'""", (self.f.org, job["notification_id"]))


@contextmanager
def provider_fixture(port, admin, *, subscriptions=False, **options):
    with api_fixture(port, admin, facilities=True, subscriptions=subscriptions) as f:
        location = change(f, "facilities/locations/create", 201, name="Provider site", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=location["location_id"], name="Provider zone",
                      description=None)
        point = change(f, "facilities/access-points/create", 201, zone_id=zone["zone_id"], name="Provider point",
                       type="GATE")["access_point_id"]
        yield NotificationFixture(f, port, point, **options)


def verify_service(port, admin):
    from access_control_acceptance import authorize, direct, fixture, proof
    from facial_recognition_smoke import camera_listener
    from gate_command_smoke import acknowledge, assert_binding, device_peer
    from gate_outcome_acceptance import harness_simulation

    SERVICE_LOGINS["gate_simulator"] = "fa_step43_gate_simulator"
    with fixture(port, admin, simulated_commands=True) as scenario:
        f = scenario.f
        n = NotificationFixture(f, port, scenario.point)
        preferences = [("EMAIL",), ("WHATSAPP",), ("EMAIL", "WHATSAPP"), ()]
        subjects = [n.configure(index, channels) for index, channels in enumerate(preferences)]
        email, whatsapp, both, _ = subjects
        with f.observer.transaction(force_rollback=True):
            rolled_back = n.source(email)
            require(n.generate() == {"inserted": 0}, "An uncommitted event reached the queue")
        require(n.generate() == {"inserted": 0} and not n.jobs(rolled_back), "A rolled-back event reached the queue")
        sources = [n.source(uid) for uid in subjects]
        require(n.generate() == {"inserted": 4} and n.generate() == {"inserted": 0}
                and [set(n.jobs(source)) for source in sources] == list(map(set, preferences))
                and n.tick() == 4 and len(n.smtp.received) == len(n.wa.calls) == 2,
                "Channel choices or committed event deduplication differed")

        only_job = n.source(whatsapp)
        require(n.generate() == {"inserted": 1}, "Expected exactly one competing job")
        claims = [uuid4(), uuid4()]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda claim: n.call("claim_notification", claim), claims))
        (claim, job), = [(claim, item) for claim, item in zip(claims, results) if item is not None]
        job_id = job["notification_id"]
        routes = ("fixture-email", "fixture-wa")
        foreign = f.foreign.organization_id
        require(n.db.call("claim_notification", foreign, uuid4()) is None
                and n.db.call("prepare_notification", foreign, job_id, claim, *routes) is None,
                "A foreign tenant obtained a job or destination")
        for role, query in (("notify_delivery", "SELECT * FROM faceaccess.notification"),
                            ("notify_receipts", "SELECT phone_encrypted FROM faceaccess.app_user")):
            permission_denied(port, role, query)
        prepared = n.call("prepare_notification", job_id, claim, *routes)
        try:
            n.custody.call("open", org=foreign, user=whatsapp, channel="WHATSAPP", value=prepared["envelope"])
        except VerificationUnavailable:
            pass
        else:
            raise AssertionError("A foreign tenant opened the destination envelope")
        n.wa.status = None
        destination = n.custody.call("open", org=f.org, user=whatsapp, channel="WHATSAPP", value=prepared["envelope"])
        result = n.routes["WHATSAPP"].send(destination, "ACCESS_GRANTED", prepared["correlation"])
        del destination
        require(result.outcome == "UNKNOWN" and n.call("finish_notification", job_id, claim, result.outcome, None)
                == {"status": "FAILED"}, "Lost provider reply did not become uncertain")
        sent = len(n.wa.calls)
        receipt = dict(channel="WHATSAPP", route="fixture-wa", occurrence=prepared["correlation"],
                       message=f"{n.wa.message_prefix}.receipt", event="provider:" + "3" * 64, status="DELIVERED")
        require(n.jobs(only_job)["WHATSAPP"]["last_error_code"] == "OUTCOME_UNKNOWN" and n.tick() == 0
                and len(n.wa.calls) == sent and n.receipts.call("receipt", org=foreign, **receipt) is None
                and n.receipts.call("receipt", org=f.org, **receipt) == {"recorded": True}
                and n.jobs(only_job)["WHATSAPP"]["status"] == "DELIVERED", "Uncertain or foreign receipt handling differed")
        n.wa.status = 200

        disabled = n.source(both)
        n.generate()
        adapter = n.routes.pop("EMAIL")
        before = len(n.smtp.received), len(n.wa.calls)
        require(n.tick() == 1 and (len(n.smtp.received), len(n.wa.calls)) == (before[0], before[1]+1)
                and n.jobs(disabled)["EMAIL"]["status"] == "CANCELLED", "Disabled channel reached the sink")
        n.routes["EMAIL"] = adapter

        stale = n.source(both)
        n.generate()
        profile = f.call("users/get", user_id=both)
        change(f, "users/contact/write", user_id=both, channel="EMAIL", value="changed@example.invalid",
               expected_updated_at=profile["updated_at"])
        before = len(n.smtp.received), len(n.wa.calls)
        require(n.tick() == 1 and (len(n.smtp.received), len(n.wa.calls)) == (before[0], before[1]+1)
                and n.jobs(stale)["EMAIL"]["status"] == "CANCELLED", "A changed destination reached the sink")
        stopped = n.source(both)
        n.generate()
        n.opt_out(both, "WHATSAPP")
        require(n.tick() == 0 and n.jobs(stopped)["WHATSAPP"]["status"] == "CANCELLED",
                "A withdrawn preference reached the provider")

        n.configure(4, ("WHATSAPP",), profile=f.call("users/get", user_id=scenario.uid))
        direct(scenario)
        certs, origin, peers = camera_listener(f)
        controller = device_peer(f, certs, origin, peers, scenario.point, "GATE_CONTROLLER")
        advance, model = harness_simulation(port, controller)
        n.wa.status = None
        # Establish a failed asynchronous handoff before exercising the normal access and simulator path.
        n.source(whatsapp)
        n.tick()
        result = authorize(scenario, proof(scenario))
        command = assert_binding(f, result["decision_id"], controller, scenario.terminal.id, scenario.point, "PASSWORD")
        require(result["result"] == "GRANTED" and acknowledge(port, controller, command["command_id"]) == "ACKNOWLEDGED"
                and model.begin(command["command_id"]) == (True, ()) and model.record(advance()) == "COMPLETED",
                "An unavailable provider interfered with access or simulation")
        require(n.tick() == 1 and n.jobs(command["access_log_id"])["WHATSAPP"]["last_error_code"] == "OUTCOME_UNKNOWN",
                "The committed access occurrence did not reach the asynchronous handoff")
    print("103 passed: four channel choices, transaction boundary, tenant isolation, competing claims, opt-out and outage",
          flush=True)


class SMTPSink(SMTPFixture):
    def delivery_result(self, sender, recipient):
        self.server.envelopes.append((sender, recipient))
        return self.server.status


def verify_smtp(port, admin):
    with provider_fixture(port, admin, smtp_fixture=SMTPSink) as n:
        n.smtp.envelopes, n.smtp.status = [], 250
        uid = n.configure(0, ("EMAIL",))
        both = n.configure(1, ("EMAIL", "WHATSAPP"))

        def job(source):
            return n.jobs(source)["EMAIL"]

        def contents(index, item):
            sender, recipient = n.smtp.envelopes[index]
            message = BytesParser(policy=policy.default).parsebytes(n.smtp.received[index])
            identifier = item["idempotency_key"] + "@faceaccess.invalid"
            require((sender, recipient) == (b"<notifications@faceaccess.invalid>", b"<notify0@example.invalid>")
                    and (message["From"], message["To"], message["Subject"], message["Message-ID"])
                    == ("notifications@faceaccess.invalid", "notify0@example.invalid",
                        "FaceAccess notification", f"<{identifier}>")
                    and message.get_content_type() == "text/plain"
                    and message.get_content().strip() == "An access request was granted."
                    and set(message.keys()) == {"From", "To", "Subject", "Message-ID", "Content-Type",
                                                "Content-Transfer-Encoding", "MIME-Version"},
                    "Loopback SMTP envelope, correlation or content allowlist differed")
            return identifier

        accepted = n.source(uid)
        require(n.tick() == 1 and len(n.smtp.received) == 1, "Expected one accepted SMTP handoff")
        first = job(accepted)
        require(first["status"] == "SENT" and first["attempt_count"] == 1
                and first["provider_message_id"] == contents(0, first), "Acceptance was not correlated")
        require(rows(n.f, """SELECT delivery_status FROM faceaccess.notification_delivery_event
            WHERE organization_id=%s AND notification_id=%s""", n.f.org, first["notification_id"])
            == [{"delivery_status": "ACCEPTED"}], "SMTP handoff did not record exactly one acceptance")

        pending = n.source(uid)
        n.smtp.status = 451
        require(n.tick() == 1, "Temporary SMTP refusal did not reach DATA")
        retry = job(pending)
        delay = (retry["next_attempt_at"] - datetime.now(timezone.utc)).total_seconds()
        require((retry["status"], retry["attempt_count"], retry["last_error_code"])
                == ("RETRY", 1, "PROVIDER_TRANSIENT") and 50 < delay <= 60 and n.tick() == 0,
                "Temporary SMTP refusal did not use bounded backoff")
        n.make_retry_due(retry)
        n.smtp.status = 250
        require(n.tick() == 1, "Safe retry was not accepted")
        retried = job(pending)
        require(retried["status"] == "SENT" and retried["attempt_count"] == 2
                and contents(1, retry) == contents(2, retried) == retried["provider_message_id"],
                "Safe retry changed the original Message-ID")

        rejected = n.source(uid)
        n.smtp.status = 550
        require(n.tick() == 1, "Permanent SMTP refusal did not reach DATA")
        failure = job(rejected)
        require((failure["status"], failure["attempt_count"], failure["last_error_code"], failure["next_attempt_at"])
                == ("FAILED", 1, "PROVIDER_REJECTED", None), "Permanent SMTP refusal was scheduled again")
        uncertain = n.source(uid)
        n.smtp.status = None
        require(n.tick() == 1, "Uncertain SMTP case did not reach DATA")
        lost = job(uncertain)
        require((lost["status"], lost["attempt_count"], lost["last_error_code"], lost["next_attempt_at"])
                == ("FAILED", 1, "OUTCOME_UNKNOWN", None) and n.tick() == 0 and len(n.smtp.received) == 5,
                "An uncertain SMTP acceptance was repeated")
        contents(3, failure)
        contents(4, lost)

        changed = n.source(both)
        n.generate()
        profile = n.f.call("users/get", user_id=both)
        change(n.f, "users/contact/write", user_id=both, channel="EMAIL", value="unverified@example.invalid",
               expected_updated_at=profile["updated_at"])
        require(n.tick() == 1 and len(n.smtp.received) == 5 and len(n.wa.calls) == 1
                and job(changed)["status"] == "CANCELLED" and n.jobs(changed)["WHATSAPP"]["status"] == "SENT",
                "Changed email destination reached SMTP or prevented independent WhatsApp delivery")
        opted_out = n.source(uid)
        n.generate()
        n.opt_out(uid, "EMAIL")
        require(n.tick() == 0 and len(n.smtp.received) == 5 and job(opted_out)["status"] == "CANCELLED",
                "Email opt-out allowed a new SMTP handoff")
    print("104 passed: SMTP envelope and content, stable safe retry, refusal, uncertain DATA and channel independence",
          flush=True)


class WhatsAppSink(WhatsAppFixture):
    def response_body(self):
        return b'{"messages":[]}' if self.server.malformed else super().response_body()


def verify_whatsapp(port, admin):
    with provider_fixture(port, admin, whatsapp_fixture=WhatsAppSink) as n:
        n.wa.malformed = False
        uid = n.configure(0, ("WHATSAPP",))
        both = n.configure(1, ("EMAIL", "WHATSAPP"))

        def job(source):
            return n.jobs(source)["WHATSAPP"]

        source = n.source(uid)
        require(n.tick() == 1 and len(n.wa.calls) == 1, "Expected one accepted WhatsApp handoff")
        accepted = job(source)
        correlation = accepted["idempotency_key"]
        message = accepted["provider_message_id"]
        require(n.wa.calls[0] == {"messaging_product": "whatsapp", "recipient_type": "individual",
                                 "to": "12025550150", "type": "template",
                                 "template": {"name": "faceaccess_access_granted", "language": {"code": "en_US"}},
                                 "biz_opaque_callback_data": correlation}
                and (accepted["status"], accepted["attempt_count"], message)
                == ("SENT", 1, f"{n.wa.message_prefix}.1"),
                "WhatsApp sender route, recipient, approved fixture template or correlation differed")

        key = uuid4().bytes
        routes = {"fixture-wa": (n.f.org, "WHATSAPP", key),
                  "foreign-wa": (n.f.foreign.organization_id, "WHATSAPP", key)}

        def receipts():
            return rows(n.f, """SELECT delivery_status FROM faceaccess.notification_delivery_event
                WHERE organization_id=%s AND notification_id=%s ORDER BY delivery_event_id""",
                n.f.org, accepted["notification_id"])

        with tls_server(lambda _: create_local_receipt_app(routes, n.receipts), n.f.root) as (origin, context):
            def callback(route, event, stage, expected=200, *, provider_message=message, signed=True):
                data = json.dumps(dict(correlation=correlation, message_id=provider_message,
                                       event_id=event, status=stage)).encode("ascii")
                digest = hmac.digest(key, data, "sha256").hex() if signed else "0" * 64
                request = Request(f"{origin}/notification-receipts/{route}", data,
                                  {"X-Hub-Signature-256": "sha256=" + digest})
                try:
                    response = urlopen(request, context=context, timeout=8)
                except HTTPError as failure:
                    response = failure
                with response:
                    require(response.status == expected and response.headers["Cache-Control"] == "no-store",
                            "Unexpected isolated receipt status or cache policy")
                    return json.load(response) if expected == 200 else None

            callback("fixture-wa", "delivery", "DELIVERED", 403, signed=False)
            callback("foreign-wa", "delivery", "DELIVERED", 403)
            callback("fixture-wa", "delivery", "DELIVERED", 403, provider_message="wamid.wrong")
            require(n.receipts.call("receipt", org=n.f.org, channel="EMAIL", route="fixture-wa",
                    occurrence=correlation, message=message, event="provider:"+"4"*64, status="DELIVERED") is None
                    and receipts() == [{"delivery_status": "ACCEPTED"}] and job(source)["status"] == "SENT",
                    "An unbound callback changed the original delivery")
            require(callback("fixture-wa", "delivery", "DELIVERED") == {"recorded": True}
                    and callback("fixture-wa", "delivery", "DELIVERED") == {"recorded": False}
                    and callback("fixture-wa", "earlier", "SENT") == {"recorded": True}
                    and job(source)["status"] == "DELIVERED"
                    and receipts() == [{"delivery_status": "ACCEPTED"}, {"delivery_status": "DELIVERED"},
                                       {"delivery_status": "SENT"}],
                    "Duplicate or reordered callbacks duplicated a receipt or regressed delivery")

        n.wa.status = 429
        limited = n.source(uid)
        for attempt, expected_delay in ((1, 60), (2, 300)):
            require(n.tick() == 1, "Rate-limited handoff was not attempted")
            retry = job(limited)
            delay = (retry["next_attempt_at"] - datetime.now(timezone.utc)).total_seconds()
            require((retry["status"], retry["attempt_count"], retry["last_error_code"])
                    == ("RETRY", attempt, "PROVIDER_TRANSIENT") and expected_delay-10 < delay <= expected_delay
                    and n.tick() == 0, "Rate-limit schedule or attempt accounting differed")
            n.make_retry_due(retry)
        require(n.tick() == 1 and n.tick() == 0, "Third rate limit exceeded the attempt budget")
        final = job(limited)
        require((final["status"], final["attempt_count"], final["last_error_code"], final["next_attempt_at"])
                == ("FAILED", 3, "PROVIDER_TRANSIENT", None), "Rate-limit exhaustion was not terminal")
        require(len(n.wa.calls) == 4 and all(request["biz_opaque_callback_data"] == final["idempotency_key"]
                                            for request in n.wa.calls[1:]), "Provider retry changed correlation")

        n.wa.status = 400
        rejected = n.source(uid)
        require(n.tick() == 1 and n.tick() == 0, "Definite WhatsApp rejection was repeated")
        failure = job(rejected)
        require((failure["status"], failure["attempt_count"], failure["last_error_code"])
                == ("FAILED", 1, "PROVIDER_REJECTED"), "Definite rejection did not close the job")

        for status, malformed in ((200, True), (None, False)):
            n.wa.status, n.wa.malformed = status, malformed
            unknown = n.source(uid)
            require(n.tick() == 1 and n.tick() == 0, "Uncertain WhatsApp handoff was repeated")
            item = job(unknown)
            require((item["status"], item["attempt_count"], item["last_error_code"], item["provider_message_id"])
                    == ("FAILED", 1, "OUTCOME_UNKNOWN", None), "Malformed or lost response was treated as definite")
        require(len(n.wa.calls) == 7, "Unexpected provider handoff count")

        stopped = n.source(both)
        n.generate()
        n.opt_out(both, "WHATSAPP")
        require(n.tick() == 1 and n.tick() == 0 and len(n.wa.calls) == 7 and len(n.smtp.received) == 1
                and job(stopped)["status"] == "CANCELLED" and n.jobs(stopped)["EMAIL"]["status"] == "SENT",
                "WhatsApp opt-out reached the sink or prevented independent email delivery")
    print("105 passed: WhatsApp contract, bounded retry, definite and uncertain outcomes, signed binding and opt-out",
          flush=True)
