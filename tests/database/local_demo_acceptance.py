"""Browser demonstration and exact history reconciliation for the local launcher."""

import json
import os
import ssl
import subprocess
import time
from functools import partial
from uuid import uuid4

from activation_concurrency import require
from administrator_web_acceptance import FRONTEND, certificate_pin
from biometric_management_smoke import rows
from notification_preferences_acceptance import post


def verified_preferences(listeners, state, channels=("EMAIL", "WHATSAPP")):
    account = {"account": "reviewer", "password": state["phrase"]}
    origin, cert = listeners["Notifications"]
    call = partial(post, origin, ssl.create_default_context(cadata=cert))
    bearer = call("authenticate", account, 200)["token"]
    for channel in channels:
        issued = call("issue", {"channel": channel}, 200, bearer)
        delivery = state["verification"].get(timeout=8)
        require(delivery["challenge_id"] == issued["challenge_id"], "Notification challenge was substituted")
        call("confirm", {"channel": channel, "challenge_id": issued["challenge_id"], "code": delivery["code"]}, 200, bearer)
        call("change", {"channel": channel, "event_type": "ACCESS_GRANTED", "expected_revision": 0,
                       "enabled": True, "request_id": str(uuid4()), "policy_version": "notifications-isolated-v1"}, 200, bearer)


def demo_browser(f, listeners, state, step):
    remaining = 30-time.time()%30
    if remaining < 8:
        time.sleep(remaining+.1)
    origin, cert = listeners["Administrator"]
    terminal, terminal_cert = listeners["Terminal"]
    subject, subject_cert = listeners["Subject"]
    notification, notification_cert = listeners["Notifications"]
    config = dict(step=step, origin=origin, certificate_pin=certificate_pin(cert), organization=f.org,
        foreign=f.foreign.organization_id,
        password=f.phrase, code=f.otp.now(), scenario=dict(barrier=str(f.root / "checkpoint") if step in (147, 148) else None, terminal=terminal, terminal_pin=certificate_pin(terminal_cert),
            subject_origin=subject, subject_pin=certificate_pin(subject_cert), phrase=state["phrase"],
            subject=subject, notifications=notification,
            access_phrase="Synthetic access " + uuid4().hex, point=state["point"], zone=state["zone"], user=state["user"],
            foreign_user=f.foreign.user_id,
            visitor_role=f.roles["Visitor"], notification_origin=notification,
            other_pin=certificate_pin(notification_cert)))
    env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
    result = subprocess.run(["node", "tests/browser.mjs"], input=json.dumps(config), cwd=FRONTEND,
                            env=env, text=True, stdout=subprocess.PIPE, timeout=130)
    require(result.returncode == 0, "Integrated browser walkthrough failed")
    if step == 115:
        return None
    prefix=f"{step} history "
    history_line=next(line for line in result.stdout.splitlines() if line.startswith(prefix))
    return json.loads(history_line.removeprefix(prefix))


def verify_frontend_foundation(f, listeners, state):
    demo_browser(f,listeners,state,115)
    print("115 passed: one Chromium session loaded all four HTTPS entries; anonymous and cross-service/foreign-tenant protected requests were denied; no access token appeared in browser storage",flush=True)


def verify(f, listeners, state):
    verified_preferences(listeners,state)
    state["obstruction"].set()
    state["whatsapp"].status = None
    history = demo_browser(f,listeners,state,80)
    access = rows(f, """SELECT access_log_id,result,authentication_method,access_point_id,user_id FROM faceaccess.access_log
        WHERE organization_id=%s ORDER BY access_log_id""", f.org)
    require([(item["authentication_method"], item["result"],item["access_point_id"],item["user_id"]) for item in access]
        == [(method,"GRANTED",state["point"],state["user"]) for method in ("FACE","PASSWORD")],
        "Authorization history did not match the face and password decisions")
    commands = rows(f, """SELECT gate_command_id,source,status,command_type,access_log_id,access_point_id
        FROM faceaccess.gate_command WHERE organization_id=%s ORDER BY gate_command_id""", f.org)
    require([(c["source"],c["status"],c["command_type"],c["access_log_id"],c["access_point_id"]) for c in commands]
        == [("AUTOMATIC","COMPLETED","OPEN",access[0]["access_log_id"],state["point"]),
            ("MANUAL","FAILED","CLOSE",None,state["point"])], "Unexpected gate command or authorization binding")
    starts = rows(f, """SELECT a.action FROM faceaccess.audit_log a JOIN faceaccess.gate_command g
        ON a.organization_id=g.organization_id AND a.target_id=g.gate_command_id
        WHERE g.organization_id=%s AND g.gate_command_id=%s AND a.target_type='gate_command'
        AND a.outcome='SUCCESS' AND a.action IN ('step62_simulator_ack','step64_simulation_start')
        AND a.occurred_at>=g.acknowledged_at AND a.occurred_at<g.expires_at ORDER BY a.audit_log_id""",
        f.org,commands[0]["gate_command_id"])
    require([row["action"] for row in starts]==["step62_simulator_ack","step64_simulation_start"],
            "Expected one timely acknowledgement and start for the automatic simulated OPEN")
    events = rows(f, """SELECT gate_event_id,event_type,provenance,gate_command_id FROM faceaccess.gate_event
        WHERE organization_id=%s ORDER BY gate_event_id""", f.org)
    require([(e["event_type"],e["provenance"],e["gate_command_id"]) for e in events]
        == [(kind,"SIMULATED",command["gate_command_id"]) for kind,command in zip(("GATE_OPENED","OBSTACLE_DETECTED"),commands)],
        "Simulator outcomes did not refer to the two exact commands")
    notifications = rows(f, """SELECT notification_id,channel,status,last_error_code,access_log_id FROM faceaccess.notification
        WHERE organization_id=%s ORDER BY notification_id""", f.org)
    require(sorted((n["access_log_id"], n["channel"], n["status"], n["last_error_code"] or "") for n in notifications)
        == [(a["access_log_id"], channel, status, error) for a in access for channel,status,error in
            (("EMAIL","SENT",""),("WHATSAPP","FAILED","OUTCOME_UNKNOWN"))], "Provider outage or delivery history differed")
    require(len(state["smtp"].received)==len(state["whatsapp"].calls)==2 and not state["errors"].is_set(),
        "Duplicate delivery or simulator failure occurred")
    evidence = {"access": (access, ("access_log_id","result","authentication_method")),
                "commands": (commands, ("gate_command_id","source","status")),
                "events": (events, ("gate_event_id","event_type","provenance")),
                "notifications": (notifications, ("notification_id","channel","status"))}
    for name, (persisted, fields) in evidence.items():
        require(sorted(history[name]) == sorted([item[field] for field in fields] for item in persisted),
                "Browser report differed from persisted " + name)
    template = rows(f, """SELECT face_data_id FROM faceaccess.face_data
        WHERE organization_id=%s AND user_id=%s""",f.org,state["user"])
    require(not template, "Withdrawal left an available facial template")
    enrollment_receipts = rows(f, """SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s
        AND action='bio58_template_enroll' AND outcome='SUCCESS'""", f.org)
    require(enrollment_receipts == [{"n": 1}], "Synthetic enrollment did not commit exactly once")
    print("80 passed: integrated Chrome walkthrough and exact persisted reconciliation for two decisions, two commands,"
          " two simulated outcomes and four notification records, including two uncertain WhatsApp outcomes.", flush=True)


def verify_rollback(f, listeners, state, port):
    from concurrent.futures import ThreadPoolExecutor
    from activation_concurrency import SERVICE_LOGINS, connect
    from administrator_login_acceptance import audit_failure
    from backend.initial_admin_activation import ActivationDatabase

    verified_preferences(listeners, state, ("EMAIL",))
    db = ActivationDatabase(partial(connect, port, SERVICE_LOGINS["notify_delivery"], "scan147"),
                            "notify_delivery", scalar=True)

    def scan():
        return db.call("generate_notifications", f.org, "demo-email", "demo-whatsapp")

    barrier = f.root / "checkpoint"
    with ThreadPoolExecutor(1) as pool:
        with audit_failure(f.observer, "step62_command_queued"):
            # A non-transactional counter distinguishes the injected exception from earlier denial.
            f.observer.execute("CREATE SEQUENCE faceaccess.test147_hits")
            f.observer.execute("""CREATE OR REPLACE FUNCTION faceaccess.test_44_fail_audit()
                RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
                BEGIN PERFORM nextval('faceaccess.test147_hits'); RAISE EXCEPTION 'Injected audit outage'; END; $$""")
            browser = pool.submit(demo_browser, f, listeners, state, 147)
            until = time.monotonic() + 100
            while not barrier.exists() and not browser.done() and time.monotonic() < until:
                time.sleep(.05)
            if browser.done():
                browser.result()
            require(barrier.exists(), "Missing browser rollback checkpoint")
            require(rows(f, "SELECT is_called,last_value FROM faceaccess.test147_hits") ==
                    [dict(is_called=True, last_value=1)], "Audit injection was not reached once")
            require(scan() == {"inserted": 0}, "Rollback produced a notification")
            for table in ("access_log", "gate_command", "gate_event", "notification"):
                require(not rows(f, f"SELECT 1 FROM faceaccess.{table} WHERE organization_id=%s", f.org),
                        "Uncommitted source escaped")
        f.observer.execute("DROP SEQUENCE faceaccess.test147_hits")
        barrier.with_suffix(".ok").touch()
        history = browser.result()
    require(scan() == scan() == {"inserted": 0}, "Rescan duplicated a job")
    check_journey(f, history, state, uncertain=True)


def verify_subscription(f, listeners, state):
    from concurrent.futures import ThreadPoolExecutor

    verified_preferences(listeners, state, ("EMAIL",))
    barrier = f.root / "checkpoint"
    with ThreadPoolExecutor(1) as pool:
        browser = pool.submit(demo_browser, f, listeners, state, 148)
        until = time.monotonic() + 100
        while not barrier.exists() and not browser.done() and time.monotonic() < until:
            time.sleep(.05)
        if browser.done():
            browser.result()
        require(barrier.exists(), "Missing enrollment checkpoint")
        require(rows(f, """SELECT octet_length(embedding_encrypted) AS size FROM faceaccess.face_data
            WHERE organization_id=%s AND user_id=%s""", f.org, state["user"]) == [{"size": 540}],
            "Expected one encrypted enrollment")
        require(rows(f, """SELECT p.user_id IS NULL AND s.status='ACTIVE' AND s.end_at IS NOT NULL
            AND clock_timestamp() >= s.start_at AND clock_timestamp() < s.end_at AS eligible
            FROM faceaccess.permission p LEFT JOIN faceaccess.user_access_plan s
            ON s.organization_id=p.organization_id AND s.plan_id=p.plan_id AND s.user_id=%s
            WHERE p.organization_id=%s AND p.zone_id=%s""", state["user"], f.org, state["zone"])
            == [{"eligible": True}], "Expected only the finite plan grant")
        # Separate the scripted administration burst from the access phase.
        # Only the fixture admission clock advances. MFA and SQL clocks stay live.
        f.now[0] += 300
        barrier.with_suffix(".ok").touch()
        until = time.monotonic() + 30
        while not barrier.with_suffix(".granted").exists() and not browser.done() and time.monotonic() < until:
            time.sleep(.05)
        if browser.done():
            browser.result()
        until = time.monotonic() + 8
        while not rows(f, "SELECT 1 FROM faceaccess.gate_event WHERE organization_id=%s AND event_type='GATE_OPENED'",
                       f.org) or not state["smtp"].received:
            if time.monotonic() > until:
                states = rows(f, "SELECT status FROM faceaccess.gate_command WHERE organization_id=%s", f.org)
                print(f"Demo missing outcome: states={states}, mail={len(state['smtp'].received)}", flush=True)
                raise AssertionError("Expected OPEN and grant mail")
            time.sleep(.05)
        barrier.with_suffix(".opened").touch()
        history = browser.result()
    require(not rows(f, "SELECT 1 FROM faceaccess.face_data WHERE organization_id=%s", f.org),
            "Withdrawal retained a template")
    require(rows(f, "SELECT status FROM faceaccess.user_access_plan WHERE organization_id=%s", f.org)
            == [{"status": "SUSPENDED"}], "Fallback restored the term")
    check_journey(f, history, state, uncertain=False)


def check_journey(f, history, state, *, uncertain):
    access = rows(f, """SELECT access_log_id,result,authentication_method,user_id,access_point_id
        FROM faceaccess.access_log WHERE organization_id=%s ORDER BY access_log_id""", f.org)
    commands = rows(f, """SELECT gate_command_id,source,status,access_log_id,command_type
        FROM faceaccess.gate_command WHERE organization_id=%s""", f.org)
    events = rows(f, """SELECT gate_event_id,event_type,provenance,gate_command_id FROM faceaccess.gate_event
        WHERE organization_id=%s""", f.org)
    jobs = rows(f, """SELECT notification_id,channel,status,access_log_id FROM faceaccess.notification
        WHERE organization_id=%s""", f.org)
    expected = [("FACE", "GRANTED")]
    if not uncertain:
        expected.extend([("PASSWORD", "DENIED"), ("PASSWORD", "GRANTED")])
    require([(a["authentication_method"], a["result"]) for a in access] == expected
            and all(a["user_id"] == state["user"] and a["access_point_id"] == state["point"] for a in access),
            "Unexpected decisions")
    require(len(commands) == 1 and commands[0]["source"] == "AUTOMATIC" and commands[0]["command_type"] == "OPEN"
            and commands[0]["access_log_id"] == access[0]["access_log_id"], "Command source mismatch")
    actions = rows(f, """SELECT action FROM faceaccess.audit_log WHERE organization_id=%s
        AND target_id=%s AND target_type='gate_command' AND action IN
        ('step62_simulator_ack','step64_simulation_start','step64_simulation_result') ORDER BY audit_log_id""",
        f.org, commands[0]["gate_command_id"])
    expected_actions = ["step62_simulator_ack", "step64_simulation_start"]
    if uncertain:
        require(commands[0]["status"] == "ACKNOWLEDGED" and not events, "Lost start gained an outcome")
    else:
        expected_actions.append("step64_simulation_result")
        require(commands[0]["status"] == "COMPLETED" and len(events) == 1 and events[0]["event_type"] == "GATE_OPENED"
                and events[0]["gate_command_id"] == commands[0]["gate_command_id"]
                and events[0]["provenance"] == "SIMULATED", "Expected one simulated OPEN")
    require([a["action"] for a in actions] == expected_actions, "Unexpected audit sequence")
    require(sorted(j["access_log_id"] for j in jobs) == [a["access_log_id"] for a in access if a["result"] == "GRANTED"]
            and all(j["channel"] == "EMAIL" and j["status"] == "SENT" for j in jobs)
            and len(state["smtp"].received) == len(jobs) and not state["whatsapp"].calls
            and not state["errors"].is_set(), "Delivery or simulator mismatch")
    for name, records, keys in (
        ("access", access, ("access_log_id","result","authentication_method")),
        ("commands", commands, ("gate_command_id","source","status")),
        ("events", events, ("gate_event_id","event_type","provenance")),
        ("notifications", jobs, ("notification_id","channel","status")),
    ):
        require(sorted(history[name]) == sorted([r[k] for k in keys] for r in records), "History mismatch: " + name)
    if not uncertain:
        print("148 passed: three decisions, one simulated OPEN and two grant emails reconciled", flush=True)
        return
    print("147 passed: rollback, lost start, repeated scans and protected browser recovery", flush=True)
