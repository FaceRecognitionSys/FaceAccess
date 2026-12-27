"""Step 99 operator console, protected receipts and simulated STOP acceptance."""

from datetime import datetime, timedelta, timezone
from uuid import UUID

from activation_concurrency import SERVICE_LOGINS, require
from administrator_web_acceptance import browser, provision_reports
from biometric_management_smoke import rows
from gate_history_acceptance import COMMANDS, EVENTS, read, window
from gate_outcome_acceptance import harness_simulation
from subscription_management_api_acceptance import wait_for_clock
from user_management_api_smoke import api_fixture


def state(f):
    return rows(f, """SELECT (SELECT count(*) FROM faceaccess.gate_command WHERE organization_id=%s) AS commands,
        (SELECT count(*) FROM faceaccess.gate_event WHERE organization_id=%s) AS events,
        (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=%s
         AND action='step64_simulation_start') AS starts""", f.org, f.org, f.org)[0]


def verify_browser_commands(c):
    f = c.f
    advance, model = harness_simulation(c.port, c.controller)
    since = datetime.now(timezone.utc)
    outcomes = {}
    issued = {}
    service = f.clients["manual_gate"]

    class Simulator:
        def call(self, operation, **fields):
            result = service.call(operation, **fields)
            if result is None or result["command_id"] in issued:
                return result
            command = c.command(result)
            kind = command["command_type"]
            issued[result["command_id"]] = (command, fields["request_id"], int(fields["sid"]))
            require(c.invoke(c.ack_call(result)) == "ACKNOWLEDGED", "Command was not acknowledged in time")
            model.obstacle(False)
            started, stopped = model.begin(command["command_id"])
            require(started, "Accepted browser command could not start in the simulator")
            if kind == "OPEN":
                require(model.state == "OPENING" and not stopped, "OPEN did not remain active before STOP")
            elif kind == "STOP":
                require(model.state == "STOPPED" and len(stopped) == 2 and advance() is None,
                        "STOP did not interrupt active movement")
                for outcome, expected in zip(stopped, ("FAILED", "COMPLETED")):
                    require(outcome.result == "STOPPED" and model.record(outcome) == expected,
                            "STOP did not record both terminal outcomes")
                    outcomes[outcome.command] = outcome
            else:
                closed = advance()
                require(closed is not None and closed.result == "CLOSED" and model.record(closed) == "COMPLETED",
                        "CLOSE did not complete in the simulator")
                outcomes[closed.command] = closed
            return result

    browser(f, 99, clients=f.clients | {"manual_gate": Simulator()}, enable_console=True,
            scenario={"point": c.point, "other_point": c.other_point})
    require([value[0]["command_type"] for value in issued.values()] == ["OPEN", "STOP", "CLOSE"]
            and state(f) == {"commands": 3, "events": 3, "starts": 3},
            "Manual console replay or rejection added a command, start or outcome")
    scope = window(since, datetime.now(timezone.utc)+timedelta(seconds=1))
    commands = f.call(COMMANDS, **scope, access_point_id=c.point, source="MANUAL")["items"]
    events = f.call(EVENTS, **scope, access_point_id=c.point)["items"]
    require(len(commands) == len(events) == 3, "Protected browser history lost commands or outcomes")
    for item in commands:
        command, request, session = issued[item["command_id"]]
        outcome = outcomes[UUID(item["command_id"])]
        require(command["requested_by"] == c.actor and command["operator_session_id"] == session
                and command["device_id"] == c.controller.device and command["access_point_id"] == c.point
                and command["organization_id"] == f.org and command["source"] == "MANUAL"
                and timedelta(0) < command["expires_at"]-command["requested_at"] <= timedelta(seconds=2),
                "Manual command lost actor, scope, session or deadline")
        queued = c.receipts("step63_manual_queued", request)
        ack = c.receipts("step63_manual_ack", item["command_id"])
        require(len(queued) == len(ack) == 1 and queued[0]["actor_user_id"] == c.actor
                and queued[0]["target_id"] == ack[0]["target_id"] == command["gate_command_id"]
                and queued[0]["occurred_at"] == command["requested_at"]
                and queued[0]["metadata"]["point_id"] == c.point
                and queued[0]["metadata"]["controller_id"] == c.controller.device
                and queued[0]["metadata"]["operation"] == command["command_type"]
                and queued[0]["metadata"]["reason"] == command["reason_code"]
                and queued[0]["metadata"]["session_id"] == session
                and ack[0]["outcome"] == "SUCCESS", "Protected manual receipts differ from the selected command")
        event, = [record for record in events if record["gate_command_id"] == item["gate_command_id"]]
        require(item["status"] == ("FAILED" if command["command_type"] == "OPEN" else "COMPLETED")
                and item["provenance"] == event["provenance"] == "SIMULATED"
                and event["event_type"] == ("GATE_CLOSED" if command["command_type"] == "CLOSE" else "GATE_STOPPED")
                and UUID(event["event_id"]) == outcome.event and event["device_id"] == c.controller.device
                and event["occurred_at"] == item["completed_at"]
                and datetime.fromisoformat(item["requested_at"]) == command["requested_at"]
                and datetime.fromisoformat(item["acknowledged_at"]) == ack[0]["occurred_at"]
                and datetime.fromisoformat(item["completed_at"]) > ack[0]["occurred_at"],
                "Protected history conflated acknowledgement, STOP interruption or completion")


def verify_expiry_and_authority(c):
    f = c.f
    pending = c.http(c.request())
    command = c.command(pending)
    before = state(f)
    wait_for_clock(f.observer, command["expires_at"])
    require(c.invoke(c.ack_call(pending)) == "EXPIRED", "Expired manual command acknowledged")
    _, model = harness_simulation(c.port, c.controller)
    require(model.begin(command["command_id"]) == (False, ()), "Expired manual command started")
    scope = window(command["requested_at"].astimezone(timezone.utc)-timedelta(seconds=1),
                   datetime.now(timezone.utc)+timedelta(seconds=1))
    _, viewer = c.session()
    expired, = read(f, COMMANDS, bearer=viewer, **scope, access_point_id=c.point, status="EXPIRED")["items"]
    receipt, = c.receipts("step63_manual_ack", pending["command_id"])
    require(expired["command_id"] == pending["command_id"] and expired["acknowledged_at"] is None
            and expired["completed_at"] is not None and receipt["outcome"] == "DENIED",
            "Expired command did not retain its protected terminal history")
    _, stale = c.session(age=300)
    c.http(c.request(), token=stale, status=403)
    _, current = c.session()
    f.observer.execute("""DELETE FROM faceaccess.role_capability WHERE organization_id=%s
        AND role_id=%s AND capability_code='manual_gate_control'""", (f.org, f.roles["Administrator"]))
    c.http(c.request("STOP"), token=current, status=403)
    require(state(f) == before, "Expiry or an unauthorized operator produced a new command, start or event")
    require(rows(f, "SELECT count(*) AS n FROM faceaccess.access_log WHERE organization_id=%s",
                 f.org) == [{"n": 0}], "Manual commands created automatic access decisions")


def run(port, admin):
    SERVICE_LOGINS["manual_gate_simulator"] = "fa_step43_manual_gate_simulator"
    with api_fixture(port, admin, facilities=True, devices=True, manual_gate=True, gate_history=True, login=False) as f:
        fixture = provision_reports(f, port, admin)
        verify_browser_commands(fixture)
        verify_expiry_and_authority(fixture)
    print("99 passed: Chrome manual OPEN/CLOSE/STOP, active STOP interruption, protected audit, replay and expiry",
          flush=True)
