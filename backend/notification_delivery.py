"""Isolated transport service. Connectors can reach loopback test providers only."""

import hashlib
import hmac
import json
import re
import smtplib
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from http.client import HTTPConnection
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from psycopg_pool import ConnectionPool
from starlette.concurrency import run_in_threadpool

from .activation_runtime import PrivateClient, serve
from .initial_admin_activation import ActivationDatabase


SUBJECTS = {
    "SUBSCRIPTION_EXPIRING": "Your access subscription is due to expire soon.",
    "SUBSCRIPTION_EXPIRED": "Your access subscription has expired.",
    "SUBSCRIPTION_RENEWED": "Your access subscription was renewed.",
    "ACCESS_GRANTED": "An access request was granted.",
    "ACCESS_DENIED": "An access request was denied.",
    "SUSPICIOUS_ACCESS": "A suspicious access event was recorded.",
    "SPOOFING_DETECTED": "A presentation-attack alert was recorded.",
    "GATE_FAULT": "A gate fault was recorded.",
}
_MESSAGE_ID = re.compile(r"[A-Za-z0-9._@:=+\-]{1,255}")
_OCCURRENCE = re.compile(r"[a-f0-9]{64}")
_DELIVERY_STATES = {"ACCEPTED", "SENT", "DELIVERED", "READ", "FAILED", "BOUNCED"}


@dataclass(frozen=True)
class Delivery:
    outcome: str
    message_id: str | None = None


def _smtp_failure(code):
    return Delivery("RETRY" if 400 <= code < 500 else "REJECTED")


@dataclass(frozen=True)
class LocalSMTP:
    route: str
    port: int

    def send(self, contact, event, occurrence):
        domain = "faceaccess.invalid"
        identifier = f"{occurrence}@{domain}"
        mail = EmailMessage()
        mail["From"] = f"notifications@{domain}"
        mail["To"] = contact
        mail["Subject"] = "FaceAccess notification"
        mail["Message-ID"] = f"<{identifier}>"
        mail.set_content(SUBJECTS[event])
        client = smtplib.SMTP(timeout=3)
        data_started = False
        try:
            code, _ = client.connect("127.0.0.1", self.port)
            if code != 220:
                return _smtp_failure(code)
            code, _ = client.helo(domain)
            if code != 250:
                return _smtp_failure(code)
            code, _ = client.mail(f"notifications@{domain}")
            if code != 250:
                return _smtp_failure(code)
            code, _ = client.rcpt(contact)
            if code not in (250, 251):
                return _smtp_failure(code)
            data_started = True
            code, _ = client.data(mail.as_bytes())
            return Delivery("ACCEPTED", identifier) if code == 250 else _smtp_failure(code)
        except smtplib.SMTPResponseException as error:
            return _smtp_failure(error.smtp_code)
        except OSError:
            return Delivery("UNKNOWN" if data_started else "RETRY")
        finally:
            client.close()


@dataclass(frozen=True)
class LocalWhatsApp:
    route: str
    port: int
    sender_id: str
    api_version: str
    token: str = field(repr=False)

    def send(self, contact, event, occurrence):
        if (re.fullmatch(r"[0-9]{1,32}", self.sender_id) is None or
                re.fullmatch(r"v[0-9]{1,3}\.[0-9]{1,2}", self.api_version) is None):
            return Delivery("REJECTED")
        path = f"/{self.api_version}/{self.sender_id}/messages"
        body = {
            "messaging_product": "whatsapp", "recipient_type": "individual", "to": contact.removeprefix("+"),
            "type": "template", "template": {"name": f"faceaccess_{event.lower()}", "language": {"code": "en_US"}},
            "biz_opaque_callback_data": occurrence,
        }
        with_local = HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            try:
                with_local.connect()
            except OSError:
                return Delivery("RETRY")
            with_local.request("POST", path, json.dumps(body),
                               {"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
            response = with_local.getresponse()
            if response.status == 429:
                return Delivery("RETRY")
            if 400 <= response.status < 500:
                return Delivery("REJECTED")
            if not 200 <= response.status < 300:
                return Delivery("UNKNOWN")
            data = response.read(8193)
            if len(data) > 8192:
                return Delivery("UNKNOWN")
            identifier = json.loads(data)["messages"][0]["id"]
            if not isinstance(identifier, str) or not _MESSAGE_ID.fullmatch(identifier):
                return Delivery("UNKNOWN")
            return Delivery("ACCEPTED", identifier)
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            return Delivery("UNKNOWN")
        finally:
            with_local.close()


class NotificationDelivery:
    def __init__(self, db, routes, custody, receipts, *, reminder_leads=None):
        self.db, self.routes, self.custody, self.receipts = db, routes, custody, receipts
        self.reminder_leads = dict(reminder_leads or {})
        if any(type(org) is not int or org not in routes or type(lead) is not int or not 1 <= lead <= 168
               for org, lead in self.reminder_leads.items()):
            raise ValueError("Invalid notification reminder settings")

    def tick(self, org, *, limit=20):
        if type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError("Invalid delivery batch limit")
        adapters = self.routes.get(org, {})
        configured = tuple(adapters[channel].route if channel in adapters else None for channel in ("EMAIL", "WHATSAPP"))
        lead = self.reminder_leads.get(org, 24)
        if lead != 24:
            configured += (lead,)
        self.db.call("generate_notifications", org, *configured)
        processed = 0
        for _ in range(limit):
            started = time.monotonic()
            claim = uuid4()
            lease = self.db.call("claim_notification", org, claim)
            if lease is None:
                break
            identifier = lease["notification_id"]
            job = self.db.call("prepare_notification", org, identifier, claim, *configured)
            if job is None:
                continue
            try:
                contact = self.custody.call("open", org=org, user=job["user_id"], channel=job["channel"], value=job["envelope"])
            except Exception:
                delivery = Delivery("RETRY")
            else:
                try:
                    if time.monotonic() - started >= 10:
                        delivery = Delivery("RETRY")
                    else:
                        delivery = adapters[job["channel"]].send(contact, job["event_type"], job["correlation"])
                except Exception:
                    delivery = Delivery("UNKNOWN")
                finally:
                    del contact
            outcome = self.db.call("finish_notification", org, identifier, claim, delivery.outcome, delivery.message_id)
            if outcome is None and delivery.outcome == "ACCEPTED":
                event = "provider:" + hashlib.sha256(("handoff:" + str(claim)).encode("ascii")).hexdigest()
                self.receipts.call("receipt", org=org, channel=job["channel"], route=job["route"],
                    occurrence=job["correlation"], message=delivery.message_id, event=event, status="ACCEPTED")
            processed += 1
        return processed


def run_notification_delivery(db_options, routes, custody, receipt_channel, stop, *, interval=1.0, reminder_leads=None):
    """Run in a background process with scoped roles and inherited custody/receipt channels."""
    if not .25 <= interval <= 60:
        raise ValueError("Invalid notification polling interval")
    with custody, receipt_channel, ConnectionPool(kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1,
                                                   open=True, check=ConnectionPool.check_connection) as pool:
        delivery = NotificationDelivery(ActivationDatabase(pool.connection, "notify_delivery", scalar=True),
                                        routes, PrivateClient(custody), PrivateClient(receipt_channel),
                                        reminder_leads=reminder_leads)
        while not stop.is_set():
            for tenant in routes:
                if stop.is_set():
                    break
                try:
                    delivery.tick(tenant)
                except Exception:
                    # Preserve an uncertain in-flight claim. Recovery fences or reconciles it later.
                    continue
            stop.wait(interval)


def run_notification_receipts(connection, db_options):
    with ConnectionPool(kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1,
                        open=True, check=ConnectionPool.check_connection) as pool:
        db = ActivationDatabase(pool.connection, "notify_receipts", scalar=True)
        def dispatch(operation, *, org, channel, route, occurrence, message, event, status):
            if operation != "receipt":
                return None
            return db.call("record_notification_receipt", org, channel, route, occurrence, message, event, status)
        serve(connection, dispatch)


def create_local_receipt_app(routes, receipts):
    """Route-scoped boundary for signed local fixtures; provider ingress stays disabled."""
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

    @app.post("/notification-receipts/{route}")
    async def receive(route: str, request: Request):
        response_headers = {"Cache-Control": "no-store"}
        settings = routes.get(route)
        if settings is None or request.client is None or request.client.host != "127.0.0.1" or request.url.query:
            return Response(status_code=403, headers=response_headers)
        org, channel, key = settings
        proof = request.headers.getlist("x-hub-signature-256")
        body = bytearray()
        async for part in request.stream():
            if len(body) + len(part) > 2048:
                return Response(status_code=413, headers=response_headers)
            body.extend(part)
        expected = "sha256=" + hmac.digest(key, body, "sha256").hex()
        if len(proof) != 1 or not proof[0].isascii() or not hmac.compare_digest(proof[0], expected):
            return Response(status_code=403, headers=response_headers)
        try:
            details = json.loads(body)
            if set(details) != {"correlation", "message_id", "event_id", "status"}:
                raise ValueError
            occurrence, message, event, status = (details[name] for name in ("correlation", "message_id", "event_id", "status"))
            if (not _OCCURRENCE.fullmatch(occurrence) or not _MESSAGE_ID.fullmatch(message) or
                    not _MESSAGE_ID.fullmatch(event) or status not in _DELIVERY_STATES):
                raise ValueError
        except (ValueError, TypeError, KeyError):
            return Response(status_code=422, headers=response_headers)
        event_key = "provider:" + hashlib.sha256(event.encode("ascii")).hexdigest()
        try:
            result = await run_in_threadpool(receipts.call, "receipt", org=org, channel=channel, route=route,
                occurrence=occurrence, message=message, event=event_key, status=status)
        except Exception:
            return Response(status_code=503, headers=response_headers)
        if result is None:
            return Response(status_code=403, headers=response_headers)
        return JSONResponse(result, headers=response_headers)

    return app
