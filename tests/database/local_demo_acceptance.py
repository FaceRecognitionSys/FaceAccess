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


def verified_preferences(listeners, state):
    account = {"account": "reviewer", "password": state["phrase"]}
    origin, cert = listeners["Notifications"]
    call = partial(post, origin, ssl.create_default_context(cadata=cert))
    bearer = call("authenticate", account, 200)["token"]
    for channel in ("EMAIL", "WHATSAPP"):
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
        password=f.phrase, code=f.otp.now(), scenario=dict(terminal=terminal, terminal_pin=certificate_pin(terminal_cert),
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
