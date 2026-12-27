"""Configurable reminder scheduling in disposable PostgreSQL."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from activation_concurrency import connect, require
from administrator_login_acceptance import audit_failure
from backend.notification_delivery import NotificationDelivery
from biometric_management_smoke import change, rows
from notification_provider_workflow_acceptance import provider_fixture
from role_administration_smoke import permission_denied


EVENTS = ("SUBSCRIPTION_EXPIRING", "SUBSCRIPTION_EXPIRED", "SUBSCRIPTION_RENEWED")


def plan(n, name):
    return change(n.f, "access-plans/create", 201, name=name, duration_days=None, description=None,
                  price=None, currency_code=None)["plan_id"]


def enable_reminders(n, uid):
    n.f.observer.execute("""INSERT INTO faceaccess.notification_preference(organization_id,user_id,channel,event_type,
        is_enabled,opt_in_at,consent_revision,policy_version,updated_at)
        SELECT %s,%s,'EMAIL',event,true,clock_timestamp()-interval '10 days',1,'notifications-isolated-v1',
        clock_timestamp() FROM unnest(%s::text[]) event""", (n.f.org, uid, list(EVENTS)))


def seeded_term(n, uid, plan_id, end):
    item, = rows(n.f, """INSERT INTO faceaccess.user_access_plan(organization_id,user_id,plan_id,start_at,end_at,
        updated_at) VALUES(%s,%s,%s,clock_timestamp()-interval '9 days',%s,clock_timestamp()) RETURNING user_access_plan_id""",
        n.f.org, uid, plan_id, end)
    return item["user_access_plan_id"]


def term_jobs(n, term):
    return rows(n.f, """SELECT notification_id,event_type,event_at,idempotency_key,status,attempt_count,last_error_code
        FROM faceaccess.notification WHERE organization_id=%s AND user_access_plan_id=%s ORDER BY notification_id""",
        n.f.org, term)


def delivery(n, lead):
    return NotificationDelivery(n.db, {n.f.org: n.routes}, n.custody, n.receipts,
                                reminder_leads={} if lead is None else {n.f.org: lead})


def clock_boundaries(n, port, admin):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    tick = timedelta(microseconds=1)
    end = now + timedelta(hours=1)
    day = timedelta(hours=24)
    with connect(port, admin, "reminder_boundaries") as conn:
        for due, term_end, instant, expected in ((now, end, now-tick, False), (now, end, now, True),
                (now, end, end-tick, True), (now, end, end, False), (end, None, end-tick, False),
                (end, None, end, True), (end, None, end+day, True), (end, None, end+day+tick, False)):
            result = conn.execute("SELECT faceaccess_auth_internal.notification_due(%s,%s,%s) AS eligible",
                                  (due, term_end, instant)).fetchone()
            require(result["eligible"] is expected, "Exact reminder eligibility boundary differed")
    permission_denied(port, "notify_receipts",
                      "SELECT faceaccess_api.generate_notifications(1,'fixture-email',NULL,1)")
    for lead in (0, 169, True, 1.5):
        try:
            delivery(n, lead)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid reminder configuration was accepted")
    require(n.call("generate_notifications", "fixture-email", None, 169) is None, "Database accepted an invalid lead")


def verify_reminders(port, admin):
    with provider_fixture(port, admin, subscriptions=True) as a:
        clock_boundaries(a, port, admin)
        uid = a.configure(0, ())
        enable_reminders(a, uid)
        now = rows(a.f, "SELECT clock_timestamp() AS at")[0]["at"]
        a.f.observer.execute("SET TIME ZONE 'UTC'")
        legacy = seeded_term(a, uid, plan(a, "Legacy"), now + timedelta(hours=3))
        indefinite = seeded_term(a, uid, plan(a, "Indefinite"), None)
        require(a.generate() == {"inserted": 1} and not term_jobs(a, indefinite), "Default or indefinite scheduling differed")
        queued, = term_jobs(a, legacy)
        require(queued["event_at"] == now - timedelta(hours=21), "Default reminder was not due 24 hours early")
        legacy_key, = rows(a.f, """SELECT encode(sha256(convert_to(jsonb_build_array(%s::bigint,%s::bigint,'EMAIL',
            'SUBSCRIPTION_EXPIRING',t.user_access_plan_id,t.end_at-interval '24 hours')::text,'UTF8')),'hex') AS key
            FROM faceaccess.user_access_plan t WHERE organization_id=%s AND user_access_plan_id=%s""",
            a.f.org, uid, a.f.org, legacy)
        require(queued["idempotency_key"] == legacy_key["key"], "Legacy occurrence key changed")
        require(delivery(a, 1).tick(a.f.org) == 0 and not a.smtp.received
                and term_jobs(a, legacy)[0]["last_error_code"] == "REMINDER_RESCHEDULED",
                "New lead did not postpone an obsolete queued handoff")
        require(delivery(a, 6).tick(a.f.org) == 1 and delivery(a, 24).tick(a.f.org) == 0
                and delivery(a, 8).tick(a.f.org) == 0 and len(a.smtp.received) == 1,
                "Rescheduling or restarting created additional handoffs")
        finished, = term_jobs(a, legacy)
        require(finished["idempotency_key"] == queued["idempotency_key"] and finished["attempt_count"] == 1,
                "Configuration change replaced the original occurrence")

        with provider_fixture(port, admin, subscriptions=True) as b:
            other_uid = b.configure(1, ())
            enable_reminders(b, other_uid)
            first = seeded_term(a, uid, plan(a, "Tenant A"), now+timedelta(hours=30))
            second = seeded_term(b, other_uid, plan(b, "Tenant B"), now+timedelta(hours=167))
            require(delivery(a, 1).tick(a.f.org) == 0 and not term_jobs(a, first)
                    and delivery(b, 168).tick(b.f.org) == 1 and len(term_jobs(b, second)) == 1,
                    "Different tenant lead times were not respected")
            require(delivery(b, 168).tick(b.f.org) == 0, "Polling generated a duplicate")

        for action in ("suspend", "revoke"):
            term = change(a.f, "subscriptions/create", 201, user_id=uid, plan_id=plan(a, action),
                          end_at=(now+timedelta(hours=20)).isoformat())
            term_id = term["user_access_plan_id"]
            a.generate()
            job, = term_jobs(a, term_id)
            claim = uuid4()
            selected = a.call("claim_notification", claim)["notification_id"]
            require(selected == job["notification_id"], "Claim did not select the pending reminder")
            change(a.f, f"subscriptions/{action}", user_access_plan_id=term_id, expected_updated_at=term["updated_at"])
            require(a.call("prepare_notification", selected, claim, "fixture-email", "fixture-wa") is None
                    and term_jobs(a, term_id)[0]["status"] == "CANCELLED", "Changed term reached the provider")

        renewal_plan = plan(a, "Contiguous renewal")
        term = change(a.f, "subscriptions/create", 201, user_id=uid, plan_id=renewal_plan,
                      end_at=(now+timedelta(hours=19)).isoformat())
        original = term["user_access_plan_id"]
        a.generate()
        args = dict(user_access_plan_id=original, expected_updated_at=term["updated_at"],
                    close_open_term=False, end_at=(now+timedelta(days=4)).isoformat())
        with audit_failure(a.f.observer, "admin_entitlement_term_renew"):
            change(a.f, "subscriptions/renew", 503, **args)
        require(a.generate() == {"inserted": 0}, "Rolled-back renewal produced a notification")
        renewed = change(a.f, "subscriptions/renew", 201, **args)["user_access_plan_id"]
        require(a.tick() == 1 and term_jobs(a, original)[0]["status"] == "CANCELLED"
                and [(job["event_type"], job["status"]) for job in term_jobs(a, renewed)] == [("SUBSCRIPTION_RENEWED", "SENT")],
                "Contiguous renewal did not suppress the expiring job or queue its own notification")

        gap = plan(a, "Renewal gap")
        expired = seeded_term(a, uid, gap, now-timedelta(hours=1))
        change(a.f, "subscriptions/create", 201, user_id=uid, plan_id=gap, start_at=(now+timedelta(hours=2)).isoformat())
        old = seeded_term(a, uid, plan(a, "Outside catch-up"), now-timedelta(hours=25))
        require(a.tick() == 1 and not term_jobs(a, old)
                and [(job["event_type"], job["status"]) for job in term_jobs(a, expired)] == [("SUBSCRIPTION_EXPIRED", "SENT")]
                and a.tick() == 0, "Renewal gap or bounded expiry catch-up differed")
    print("108 passed: eight exact clock boundaries, lead 1/24/168, legacy deduplication, lifecycle and catch-up", flush=True)
