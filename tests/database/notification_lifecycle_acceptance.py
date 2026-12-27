"""Focused notification lifecycle checks through the protected isolated interfaces."""

import time
from dataclasses import replace
from functools import partial

from activation_concurrency import require
from administrator_login_smoke import post
from administrator_web_acceptance import FRONTEND, browser, certificate_pin, provide_test_operator
from backend.administrator_auth import AdminTokens, create_administrator_app
from backend.notification_preferences import HistoryRow
from biometric_management_smoke import change, rows
from manual_gate_acceptance import ManualFixture
from notification_preferences_acceptance import run
from notification_provider_workflow_acceptance import NotificationFixture, SMTPSink, provider_fixture
from user_management_api_smoke import api_fixture, tls_server


def verify_consent(port, admin):
    run(port, admin, browser=browser, provide_operator=provide_test_operator,
        build=FRONTEND / "dist", certificate_pin=certificate_pin, lifecycle=True)


def read_history(f, history, *, expected=200, **filters):
    holder = ManualFixture.__new__(ManualFixture)
    holder.f, holder.actor, holder.issuer = f, f.subject.user_id, AdminTokens(f.clients["signing_key"])
    _, token = holder.session()
    with tls_server(partial(create_administrator_app, **f.clients, notification_history=history), f.root) as (origin, ctx):
        result, _ = post(origin, ctx, "notifications/list", {"organization": f.org, **filters},
                         token=token, status=expected)
    return result


def verify_consent_handoff(f, port, admin, uid, profile, contact, request, bearer, update, messages, history, issued_at):
    site = change(f, "facilities/locations/create", 201, name="Consent site", address="Synthetic", time_zone="UTC")
    zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Consent zone", description=None)
    point = change(f, "facilities/access-points/create", 201, zone_id=zone["zone_id"], name="Consent point", type="GATE")
    n = NotificationFixture(f, port, point["access_point_id"], smtp_fixture=SMTPSink)
    n.smtp.envelopes, n.smtp.status = [], 250
    old = n.source(uid)
    require(n.generate() == {"inserted": 2}, "Authorized verification and preferences did not enqueue both channels")
    require(update("EMAIL", 1, False) == {"revision": 2} and n.tick() == 1
            and n.jobs(old)["EMAIL"]["status"] == "CANCELLED" and not n.smtp.received
            and n.jobs(old)["WHATSAPP"]["status"] == "SENT", "Opt-out interfered with independent delivery")
    audits = rows(f, """SELECT metadata FROM faceaccess.audit_log WHERE organization_id=%s AND actor_user_id=%s
        AND action='notification_preference_changed' AND metadata->>'revision'='2'""", f.org, uid)
    require(audits == [{"metadata": {"channel": "EMAIL", "event_type": "ACCESS_GRANTED", "revision": 2,
                                     "enabled": False, "cancelled": 1}}], "Opt-out did not append exactly one audit")
    profile = contact(profile, "EMAIL", "renewed@example.invalid")
    time.sleep(max(0, 16 - (time.monotonic() - issued_at)))
    issued = request("issue", {"channel": "EMAIL"}, 200, bearer)
    delivered = messages.get(timeout=8)
    require(delivered["destination"] == "renewed@example.invalid", "Verification used the replaced destination")
    request("confirm", {"channel": "EMAIL", "challenge_id": issued["challenge_id"], "code": delivered["code"]}, 200, bearer)
    current = request("read", {}, 200, bearer)["items"]
    email = next(item for item in current if item["event_type"] == "ACCESS_GRANTED" and item["channel"] == "EMAIL")
    require(email["verified"] and not email["enabled"], "Reverification restored consent automatically")
    update("EMAIL", email["revision"], True)
    new = n.source(uid)
    require(n.tick() == 2 and n.jobs(new)["EMAIL"]["status"] == "SENT" and n.jobs(old)["EMAIL"]["status"] == "CANCELLED"
            and n.smtp.envelopes == [(b"<notifications@faceaccess.invalid>", b"<renewed@example.invalid>")],
            "Explicit re-opt-in did not deliver exactly once to the new destination")
    projection = read_history(f, history, channel="EMAIL")["items"]
    require(len(projection) == 2 and {item["status"] for item in projection} == {"SENT", "CANCELLED"}
            and all(set(item) == set(HistoryRow.model_fields) for item in projection), "Protected history differed")
    with api_fixture(port, admin) as foreign:
        require(not read_history(foreign, history)["items"], "Other tenant saw notification history")
    f.observer.execute("""DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s
        AND capability_code='view_notification_history'""", (f.org, f.roles["Administrator"]))
    require(read_history(f, history, expected=403) == {"status": "denied"}, "History denial exposed details")
    print("106 passed: protected consent, verified replacement, cancelled handoff, fresh delivery and isolated history", flush=True)


def verify_channel_routing(port, admin):
    with (provider_fixture(port, admin, smtp_fixture=SMTPSink) as a,
          provider_fixture(port, admin, smtp_fixture=SMTPSink) as b):
        tenants = (a, b)
        recipients = [n.configure(index, ("EMAIL", "WHATSAPP")) for index, n in enumerate(tenants)]
        for n in tenants:
            n.smtp.envelopes, n.smtp.status = [], 250
            for channel, adapter in n.routes.items():
                n.routes[channel] = replace(adapter, route=f"{adapter.route}-{n.f.org}")
        a.smtp.status, b.wa.status = 451, 429
        for n, uid, failed, successful in zip(tenants, recipients, ("EMAIL", "WHATSAPP"), ("WHATSAPP", "EMAIL")):
            event = n.source(uid)
            require(n.tick() == 2, "Both selected channels did not attempt the same occurrence")
            jobs = n.jobs(event)
            require(jobs[failed]["status"] == "RETRY" and jobs[successful]["status"] == "SENT" and n.tick() == 0,
                    "Failure on one channel altered the independent channel")
            n.make_retry_due(jobs[failed])
            n.smtp.status, n.wa.status = 250, 200
            require(n.tick() == 1 and n.tick() == 0, "Retry duplicated the successful channel")
            after = n.jobs(event)
            require(after[failed]["attempt_count"] == 2 and after[successful]["attempt_count"] == 1
                    and all(job["status"] == "SENT" for job in after.values()), "Unexpected final channel state")
            persisted = rows(n.f, """SELECT channel,provider_route FROM faceaccess.notification
                WHERE organization_id=%s AND access_log_id=%s""", n.f.org, event)
            require({row["channel"]: row["provider_route"] for row in persisted}
                    == {channel: adapter.route for channel, adapter in n.routes.items()}, "Stored routes crossed tenants")
        for index, n in enumerate(tenants):
            require(n.smtp.envelopes == [(b"<notifications@faceaccess.invalid>",
                    f"<notify{index}@example.invalid>".encode("ascii"))] * (2-index)
                    and [request["to"] for request in n.wa.calls] == [f"1202555015{index}"] * (1+index),
                    "A sink received a foreign or duplicate successful delivery")
        counts = tuple((len(n.smtp.received), len(n.wa.calls)) for n in tenants)
        event = a.source(recipients[0])
        a.call("generate_notifications", *(a.routes[channel].route for channel in ("EMAIL", "WHATSAPP")))
        del a.routes["WHATSAPP"]
        require(a.tick() == 1 and a.jobs(event)["WHATSAPP"]["status"] == "CANCELLED" and b.tick() == 0
                and tuple((len(n.smtp.received), len(n.wa.calls)) for n in tenants)
                == ((counts[0][0]+1, counts[0][1]), counts[1]), "Disabled channel used a fallback route")
    print("107 passed: both independent failure orderings, same-occurrence retries and two isolated route sets", flush=True)
