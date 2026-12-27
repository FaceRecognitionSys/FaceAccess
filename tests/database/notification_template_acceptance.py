"""Localized notification templates exercised with the real adapters and loopback sinks."""

from datetime import date, datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from unittest.mock import patch
from uuid import uuid4

from activation_concurrency import SERVICE_LOGINS, require
from activation_runtime_integration import worker_options
from backend.notification_delivery import NotificationDelivery
from backend.notification_preferences import HistoryRow
from backend.notification_templates import CATALOG_VERSION, notification_variables, render_notification
from biometric_management_smoke import rows
from notification_lifecycle_acceptance import alert_recipient, read_history
from notification_preferences_acceptance import observed_service, start
from notification_provider_workflow_acceptance import SMTPSink, provider_fixture
from notification_reminder_acceptance import enable_reminders, plan, seeded_term, term_jobs


EVENTS = {
    "SUBSCRIPTION_EXPIRING", "SUBSCRIPTION_EXPIRED", "SUBSCRIPTION_RENEWED", "ACCESS_GRANTED",
    "ACCESS_DENIED", "SUSPICIOUS_ACCESS", "SPOOFING_DETECTED", "GATE_FAULT",
}


def verify_catalog(n):
    require(CATALOG_VERSION == 1, "Unexpected isolated catalog version")
    for event in EVENTS:
        for locale in ("en_US", "fr_FR"):
            for channel in ("EMAIL", "WHATSAPP"):
                values = notification_variables(event, channel, locale, "2026-12-27")
                template = render_notification(event, channel, locale, values)
                if channel == "EMAIL":
                    require(all(template), "Incomplete SMTP template")
                else:
                    require(template["name"] == f"faceaccess_{event.lower()}" and template["language"] == {"code": locale},
                            "Incomplete provider template")
    for channel in ("EMAIL", "WHATSAPP"):
        require(render_notification("ACCESS_DENIED", channel, "es_MX", {})
                == render_notification("ACCESS_DENIED", channel, "en_US", {}), "Locale fallback differed")
        adapter = n.routes[channel]
        target = "test@example.invalid" if channel == "EMAIL" else "+12025550150"
        for event, values in (("UNKNOWN_EVENT", {}), ("SUBSCRIPTION_EXPIRING", {}),
                ("SUBSCRIPTION_EXPIRING", {"expiry_date": "2026-12-27\r\nBcc: fixture@example.invalid"}),
                ("SUBSCRIPTION_EXPIRING", {"expiry_date": datetime.now(timezone.utc)}),
                ("SUBSCRIPTION_EXPIRING", {"expiry_date": date(2026,12,27), "extra": "unexpected"}),
                ("SPOOFING_DETECTED", {"expiry_date": date(2026,12,27)})):
            require(adapter.send(target, event, "5"*64, locale="fr_FR", variables=values).outcome == "REJECTED",
                    "An invalid template reached the adapter transport")
    require(not n.smtp.received and not n.wa.calls, "Invalid template caused a provider call")


def verify_templates(port, admin):
    with provider_fixture(port, admin, subscriptions=True, smtp_fixture=SMTPSink) as n:
        f = n.f
        n.smtp.envelopes, n.smtp.status = [], 451
        n.wa.language = "fr_FR"
        verify_catalog(n)
        uid = n.configure(0, ())
        enable_reminders(n, uid)
        f.observer.execute("""INSERT INTO faceaccess.notification_preference(organization_id,user_id,channel,event_type,
            is_enabled,opt_in_at,consent_revision,policy_version,updated_at)
            SELECT organization_id,user_id,'WHATSAPP',event_type,is_enabled,opt_in_at,consent_revision,policy_version,updated_at
            FROM faceaccess.notification_preference WHERE organization_id=%s AND user_id=%s
            AND channel='EMAIL' AND event_type='SUBSCRIPTION_EXPIRING'""", (f.org, uid))
        end = datetime.now(timezone.utc) + timedelta(hours=3)
        term = seeded_term(n, uid, plan(n, "French reminder"), end)
        def worker():
            return NotificationDelivery(n.db, {f.org:n.routes}, n.custody, n.receipts,
                                        reminder_leads={f.org:4}, locales={f.org:"fr_FR"})
        require(worker().tick(f.org) == 2, "Localized reminder handoffs did not reach both adapters")
        wa, = n.wa.calls
        require(wa["template"] == {"name": "faceaccess_subscription_expiring", "language": {"code": "fr_FR"},
                "components": [{"type": "body", "parameters": [{"type": "text", "text": end.date().isoformat()}]}]}
                and wa["to"] == "12025550150" and any(item["idempotency_key"] == wa["biz_opaque_callback_data"]
                                                        for item in term_jobs(n, term)),
                "Localized WhatsApp fields or correlation differed")
        retry, = [item for item in term_jobs(n, term) if item["status"] == "RETRY"]
        n.make_retry_due(retry)
        n.smtp.status = 250
        require(worker().tick(f.org) == 1 and len(n.wa.calls) == 1 and len(n.smtp.received) == 2
                and n.smtp.received[0] == n.smtp.received[1], "Safe retry changed localized SMTP content or duplicated another channel")
        message = BytesParser(policy=policy.default).parsebytes(n.smtp.received[0])
        require(message["Subject"] == "Notification FaceAccess"
                and message["Message-ID"] == f"<{retry['idempotency_key']}@faceaccess.invalid>"
                and message.get_content().strip() == f"Votre abonnement d’accès expire le {end.date().isoformat()} (UTC).",
                "French SMTP content or correlation differed")

        alert_recipient(n, f.subject.user_id)
        f.observer.execute("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,event_id,event_type,
            severity,occurred_at) VALUES(%s,%s,%s,'GATE_FAULT','WARNING',clock_timestamp())""", (f.org, n.point, uuid4()))
        require(worker().tick(f.org) == 1 and BytesParser(policy=policy.default).parsebytes(n.smtp.received[-1])
                .get_content().strip() == "Une panne de portail a été enregistrée.", "Localized fixed alert copy differed")

        invalid = seeded_term(n, uid, plan(n, "Invalid template input"), end)
        original_call = n.db.call
        def malformed(routine, *args):
            result = original_call(routine, *args)
            return result | {"expires_on": "2026-99-99"} if routine == "prepare_notification" and result else result
        with patch.object(n.db, "call", side_effect=malformed):
            require(worker().tick(f.org) == 2, "Invalid reminder content did not reach bounded terminal disposition")
        require(len(n.smtp.received) == 3 and len(n.wa.calls) == 1
                and {(item["status"],item["last_error_code"],item["attempt_count"]) for item in term_jobs(n, invalid)}
                == {("FAILED","PROVIDER_REJECTED",1)} and worker().tick(f.org) == 0,
                "Malformed content was delivered or retried")
        SERVICE_LOGINS["notify_history"] = "fa_step43_notify_history"
        history, _ = start(f, observed_service, (worker_options(port, "notify_history", "110"), "notify_history"))
        projected = read_history(f, history)["items"]
        receipt = rows(f, """SELECT channel,provider_route,delivery_status,error_code
            FROM faceaccess.notification_delivery_event WHERE organization_id=%s""", f.org)
        require(len(projected) == 5 and all(set(item) == set(HistoryRow.model_fields) for item in projected)
                and len(receipt) == 3 and all(item["delivery_status"] == "ACCEPTED" and item["error_code"] is None
                                            for item in receipt), "Template content leaked into the safe projections")
    print("110 passed: 32 catalog entries, isolated French reminder and alert, byte-stable retry and input rejection", flush=True)
