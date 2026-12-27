"""Gate simulation acceptance with the existing model, authenticated routines and history."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import UUID, uuid4

from activation_concurrency import SERVICE_LOGINS, require
from backend.activation_crypto import VerificationUnavailable
from biometric_management_smoke import rows
from gate_history_acceptance import COMMANDS, EVENTS, read, window
from gate_outcome_acceptance import harness_simulation, simulations
from manual_access_workflow_acceptance import state
from manual_gate_acceptance import ManualFixture
from subscription_management_api_acceptance import wait_for_clock
from user_management_api_smoke import api_fixture


def reconcile_simulation(c, since):
    f = c.f
    scope = window(since, datetime.now(timezone.utc) + timedelta(seconds=1))
    commands = read(f, COMMANDS, **scope, access_point_id=c.point)["items"]
    events = read(f, EVENTS, **scope, access_point_id=c.point)["items"]
    stored = rows(f, """SELECT e.gate_event_id,e.event_id,e.gate_command_id,e.occurred_at,e.event_type,
        a.request_id AS start_id,a.occurred_at AS started_at,r.occurred_at AS finished_at,r.metadata,
        g.command_id,g.acknowledged_at,g.expires_at,g.completed_at,g.status
        FROM faceaccess.gate_event e
        LEFT JOIN faceaccess.gate_command g USING (organization_id,gate_command_id)
        LEFT JOIN faceaccess.audit_log a ON a.organization_id=e.organization_id
            AND a.target_id=e.gate_command_id AND a.action='step64_simulation_start'
        LEFT JOIN faceaccess.audit_log r ON r.organization_id=e.organization_id
            AND r.target_id=e.gate_command_id AND r.action='step64_simulation_result'
        WHERE e.organization_id=%s AND e.access_point_id=%s""", f.org, c.point)
    require(len(events) == len(stored) == len({item["event_id"] for item in events}),
            "Simulated observation or outcome persisted more than once")
    by_event = {item["gate_event_id"]: item for item in events}
    by_command = {item["gate_command_id"]: item for item in commands}
    for row in stored:
        event = by_event[row["gate_event_id"]]
        require(UUID(event["event_id"]) == row["event_id"] and event["event_type"] == row["event_type"]
                and datetime.fromisoformat(event["occurred_at"]) == row["occurred_at"]
                and event["device_id"] == c.controller.device and event["provenance"] == "SIMULATED",
                "Protected event history lost its simulated source")
        if row["gate_command_id"] is not None:
            command = by_command[row["gate_command_id"]]
            require(event["gate_command_id"] == command["gate_command_id"]
                    and UUID(command["command_id"]) == row["command_id"] and command["status"] == row["status"]
                    and command["provenance"] == "SIMULATED"
                    and row["metadata"]["start_id"] == str(row["start_id"])
                    and row["metadata"]["event_id"] == str(row["event_id"])
                    and row["acknowledged_at"] <= row["started_at"] < row["expires_at"]
                    and row["started_at"] <= row["finished_at"] == row["completed_at"] == row["occurred_at"]
                    and datetime.fromisoformat(command["completed_at"]) == row["finished_at"],
                    "Simulated outcome did not reconcile with its start and command")
    return commands


def verify_simulation(port, admin):
    SERVICE_LOGINS["manual_gate_simulator"] = "fa_step43_manual_gate_simulator"
    with api_fixture(port, admin, facilities=True, devices=True, manual_gate=True, gate_history=True) as f:
        c = ManualFixture(f, port, admin)
        since = datetime.now(timezone.utc)
        advance, model = harness_simulation(port, c.controller)
        simulations(c, model, advance)
        completed = rows(f, """SELECT command_id FROM faceaccess.gate_command
            WHERE organization_id=%s AND status='COMPLETED' AND command_type='OPEN'""", f.org)[0]["command_id"]
        stale = c.http(c.request("OPEN"))
        stale_id = UUID(stale["command_id"])
        cutoff = c.command(stale)["expires_at"]
        before = state(f)

        advance, model = harness_simulation(port, c.controller)
        with patch.object(model._db, "call", side_effect=VerificationUnavailable("Synthetic controller link unavailable")):
            require(model.begin(stale_id) == (False, ()) and model.state == "CLOSED",
                    "Controller outage authorized remote motion")
            require(model.emergency_egress() == () and model.state == "OPEN",
                    "Local simulated emergency release depended on the service")
        wait_for_clock(f.observer, cutoff)
        require(c.invoke(c.ack_call(stale)) == "EXPIRED" and model.begin(stale_id) == (False, ())
                and model.begin(completed) == (False, ()) and state(f) == before,
                "Recovery replayed motion or accepted an expired command")
        observation = uuid4()
        require(model.record_observation(observation, "EMERGENCY_EGRESS")
                and model.record_observation(observation, "EMERGENCY_EGRESS"), "Local observation did not reconcile")
        require(rows(f, """SELECT count(*) AS n FROM faceaccess.gate_event WHERE organization_id=%s
            AND event_id=%s AND event_type='EMERGENCY_EGRESS'""", f.org, observation) == [{"n": 1}],
            "Egress observation replay duplicated its record")
        fresh = c.http(c.request("OPEN"))
        command_id = UUID(fresh["command_id"])
        require(c.invoke(c.ack_call(fresh)) == "ACKNOWLEDGED" and model.begin(command_id) == (True, ()),
                "A fresh command could not start after recovery")
        outcome = advance()
        require(outcome.result == "OPENED" and model.record(outcome) == "COMPLETED"
                and model.begin(command_id) == (False, ()), "Recovered command did not finish exactly once")
        require(state(f) == {"commands": before["commands"] + 1, "events": before["events"] + 2,
                             "starts": before["starts"] + 1}, "Recovery produced unexpected simulation records")
        history = reconcile_simulation(c, since)
        require(sum(row["command_id"] == stale["command_id"] and row["status"] == "EXPIRED" for row in history) == 1,
                "Protected history lost the stale command disposition")
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.access_log WHERE organization_id=%s", f.org) == [{"n": 0}],
                "Simulator diagnostics created an access decision")
    print("101 passed: movement, clearance, STOP, offline emergency release, expiry, recovery and protected history",
          flush=True)
