"""Step 64 simulation and outcome acceptance on isolated PostgreSQL."""

import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import partial
from uuid import UUID, uuid4

from activation_concurrency import SERVICE_LOGINS, connect, require
from activation_runtime_integration import change_db
from administrator_login_acceptance import audit_failure
from backend.activation_crypto import VerificationUnavailable
from backend.gate_simulation import GateSimulation, SimulationOutcome
from backend.initial_admin_activation import ActivationDatabase, ActivationTransactionError
from biometric_authorization_acceptance import call, wait_for_advisory
from biometric_management_smoke import rows
from gate_command_acceptance import race
from manual_gate_acceptance import ManualFixture
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture


START = "start_gate_simulation"
FINISH = "finish_gate_simulation"
OBSERVE = "record_gate_simulation_observation"
ROLE = "gate_outcome"


def harness_simulation(port, controller):
    SERVICE_LOGINS[ROLE] = "fa_step43_gate_outcome"
    db = ActivationDatabase(partial(connect, port, SERVICE_LOGINS[ROLE], "gate64_runtime"), ROLE, scalar=True)
    time = [100.0]
    model = GateSimulation(db, controller, clock=lambda: time[0])

    def advance():
        time[0] += .2
        outcomes = model.advance()
        return outcomes[0] if outcomes else None

    return advance, model


def simulations(c, model, advance):
    def issue(operation):
        request = c.http(c.request(operation))
        require(c.invoke(c.ack_call(request)) == "ACKNOWLEDGED", "Manual acknowledgement failed")
        return UUID(request["command_id"])

    cmd = issue("OPEN")
    require(model.begin(cmd) == (True, ()) and model.state == "OPENING" and model.advance() == (), "Opening boundary failed")
    outcome = advance()
    require(outcome.result == "OPENED" and model.record(outcome) == "COMPLETED", "Opening outcome failed")
    require(model.begin(cmd) == (False, ()) and model.record(outcome) == "COMPLETED", "Completed command replay differed")
    require(model.record(replace(outcome, event=uuid4())) is None, "Outcome payload substitution succeeded")
    model.passage()
    require(model.state == "OPEN", "Unknown safety permitted autonomous closing")
    model.obstacle(False)
    model.passage()
    require(model.state == "CLOSING" and advance() is None and model.state == "CLOSED", "Clear passage did not close the model")

    require(model.begin(issue("CLOSE"))[0], "Manual close did not start")
    require(not model.begin(issue("OPEN"))[0], "Overlapping simulated movement started")
    stopped = model.obstacle(True)
    require(model.state == "STOPPED" and model.record(stopped[0]) == "FAILED" and advance() is None,
            "Obstacle failed to halt closure")
    blocked, failed = model.begin(issue("CLOSE"))
    require(not blocked and model.record(failed[0]) == "FAILED", "Obstruction allowed remote closing")
    require(model.begin(issue("OPEN"))[0], "Synthetic opening did not start")
    accepted, halted = model.begin(issue("STOP"))
    require(accepted and len(halted) == 2 and model.record(halted[0]) == "FAILED" and model.record(halted[1]) == "COMPLETED",
            "Manual STOP did not halt and record both commands")
    model.obstacle(False)
    require(model.begin(issue("CLOSE"))[0] and model.record(advance()) == "COMPLETED", "Clear manual close did not finish")
    require(model.begin(issue("OPEN"))[0] and model.record(model.fault()[0]) == "FAILED", "Injected fault did not fail the command")
    event = uuid4()
    require(model.record_observation(event,"PASSAGE_DETECTED") and model.record_observation(event,"PASSAGE_DETECTED")
            and not model.record_observation(event,"EMERGENCY_EGRESS"), "Observation deduplication failed")
    for kind in ("OBSTACLE_DETECTED","EMERGENCY_EGRESS"):
        require(model.record_observation(uuid4(),kind), "Local observation was not stored")


def transactions(c, port, admin, pg_bin):
    f, controller = c.f, c.controller
    peer = (f.org,controller.device,bytes.fromhex(controller.fingerprint),controller.expires)

    def make():
        binding, _ = c.session()
        return c.invoke(c.create_call(binding,c.request()))

    pending = make()
    cmd, start = UUID(pending["command_id"]), uuid4()
    def start_task():
        return ROLE,START,(*peer,cmd,start)

    require(c.invoke(start_task()) is None and c.invoke((ROLE,FINISH,(*peer,cmd,start,uuid4(),"OPENED"))) is None,
            "Unacknowledged command crossed simulation boundary")
    require(c.invoke(c.ack_call(pending)) == "ACKNOWLEDGED", "Race fixture failed to acknowledge")
    first, second = race(f,port,start_task(),start_task())
    require(first["operation"] == "OPEN" and second is None, "Start replay released additional authority")
    event = uuid4()
    finish = (ROLE,FINISH,(*peer,cmd,start,event,"OPENED"))
    wrong_point = (f.org,c.other.device,bytes.fromhex(c.other.fingerprint),c.other.expires)
    require(c.invoke((ROLE,FINISH,(*wrong_point,cmd,start,event,"OPENED"))) is None
            and c.invoke((ROLE,FINISH,(f.foreign.organization_id,*peer[1:],cmd,start,event,"OPENED"))) is None
            and c.invoke((ROLE,FINISH,(peer[0],peer[1],bytes(32),peer[3],cmd,start,event,"OPENED"))) is None,
            "Substituted controller, point or tenant finalized a command")
    require(c.invoke((ROLE,FINISH,(*peer,cmd,uuid4(),event,"OPENED"))) is None, "Substituted start ID finalized a command")
    with audit_failure(f.observer,"step64_simulation_result"):
        try:
            c.invoke(finish)
        except Exception as error:
            require(getattr(error,"sqlstate",None) == "P0001", "Unexpected outcome rollback error")
        else:
            raise AssertionError("Outcome audit failure did not abort")
    require(c.command(pending)["status"] == "ACKNOWLEDGED" and not rows(f,"SELECT 1 FROM faceaccess.gate_event WHERE event_id=%s",event),
            "Outcome persisted despite protected audit failure")
    require(race(f,port,finish,finish) == ("COMPLETED","COMPLETED")
            and len(c.receipts("step64_simulation_result",cmd)) == 1, "Concurrent outcome transition duplicated")
    obs = (ROLE,OBSERVE,(*peer,uuid4(),"PASSAGE_DETECTED"))
    # Hold the first event transaction to establish the same observed advisory ordering.
    require(race(f,port,obs,obs) == (True,True), "Concurrent observation replay differed")

    pending = make()
    cmd, start = UUID(pending["command_id"]), uuid4()
    require(c.invoke(c.ack_call(pending)) == "ACKNOWLEDGED", "Expiry fixture failed to acknowledge")
    cutoff = c.command(pending)["expires_at"]
    with ThreadPoolExecutor(max_workers=1) as executor, f.observer.transaction():
        f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)",(f.org,))
        pending_start = executor.submit(call,port,ROLE,"gate64_expiring",START,*[start_task()[2]])
        wait_for_advisory(f,"gate64_expiring")
        require(rows(f,"SELECT clock_timestamp()<%s AS fresh",cutoff)[0]["fresh"], "Start expired before the lock wait")
        f.observer.execute("SELECT pg_sleep(greatest(0,extract(epoch FROM %s-clock_timestamp())))",(cutoff,))
    require(pending_start.result(timeout=5) is None,"Start succeeded across its exact expiry")

    pending = make()
    cmd, start = UUID(pending["command_id"]), uuid4()
    require(c.invoke(c.ack_call(pending)) == "ACKNOWLEDGED" and c.invoke(start_task()) is not None,"Lost-start fixture did not commit")
    report = (ROLE,FINISH,(*peer,cmd,start,uuid4(),"OPENED"))
    def disconnected():
        class Offline:
            def call(self, *_):
                raise VerificationUnavailable("Synthetic outage")
        model = GateSimulation(Offline(),controller)
        require(model.begin(cmd) == (False,()) and model.state == "CLOSED", "Outage released movement")
        require(model.emergency_egress() == () and model.state == "OPEN", "Simulated local egress depended on the database")
    change_db(port,admin,pg_bin,f.directory,disconnected)
    f.observer = f.stack.enter_context(connect(port,admin,"gate64_recovery",autocommit=True))
    require(c.invoke(start_task()) is None and c.command(pending)["status"] == "ACKNOWLEDGED", "Restart repeated unknown movement")
    cutoff = c.command(pending)["acknowledged_at"]
    f.observer.execute("SELECT pg_sleep(greatest(0,extract(epoch FROM %s+interval '5 seconds'-clock_timestamp())))",(cutoff,))
    require(c.invoke(report) is None,"Late outcome finalized an unknown command")
    for statement in ("SELECT * FROM faceaccess.gate_event","SET ROLE faceaccess_gate_outcome_owner",
                      "SELECT faceaccess_api.acknowledge_simulated_manual(1,1,NULL,now(),NULL)"):
        permission_denied(port,ROLE,statement)


def run(port, admin, pg_bin):
    for role in (ROLE,"manual_gate_simulator"):
        SERVICE_LOGINS[role] = "fa_step43_"+role
    with api_fixture(port,admin,facilities=True,devices=True,manual_gate=True) as f:
        c = ManualFixture(f,port,admin)
        advance, model = harness_simulation(port,c.controller)
        simulations(c,model,advance)
        transactions(c,port,admin,pg_bin)
        require(rows(f,"SELECT count(*) AS n FROM faceaccess.access_log WHERE organization_id=%s",f.org) == [{"n":0}]
                and rows(f,"SELECT DISTINCT provenance FROM faceaccess.gate_event WHERE organization_id=%s",f.org) == [{"provenance":"SIMULATED"}],
                "Simulated outcomes altered decision history or lost provenance")
    print("64 passed: deterministic movement, safety observations, concurrent start/outcome, deadlines, rollback and restart",flush=True)


if __name__ == "__main__":
    run(int(sys.argv[1]),sys.argv[2],sys.argv[3])
