"""Software-only controller, real device TLS and disposable gate transactions."""

import json
import multiprocessing as mp
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from dataclasses import replace
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from struct import pack
from time import monotonic_ns, sleep
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from controller_tls import controller_context
from access_decision_smoke import enrollment
from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import process, worker_options
from administrator_login_acceptance import audit_failure
from backend.activation_runtime import PrivateClient, serve
from backend.controller_diagnostics import BUFFER_LIMIT, LIFETIME_NS, MAX_ATTEMPTS, RETRY_NS, ControllerDiagnostics, Observation
from backend.device_tls import bind_controller_diagnostics
from backend.software_gate import run_software_gate
from biometric_authorization_acceptance import arguments, call
from biometric_management_smoke import change, rows
from device_management_smoke import device_call
from facial_recognition_smoke import camera_listener, grant_consent
from gate_command_smoke import command_for, device_peer
from notification_preferences_acceptance import start
from permission_management_api_smoke import _UNBOUNDED
from recognition_pipeline_smoke import insert_template
from role_administration_smoke import permission_denied
from terminal_password_smoke import enroll_terminal, post, start_terminal
from user_management_api_smoke import api_fixture


def exchange(http, operation, payload):
    try:
        path = "/device/identity" if operation == "identity" else "/device/simulation/"+operation
        http.request("POST", path, json.dumps(payload), {"Content-Type": "application/json"})
        response = http.getresponse()
        body = response.read(513)
        require(len(body) <= 512 and response.headers.get("Cache-Control") == "no-store", "Unbounded simulation response")
        data = json.loads(body)
        require(response.status == 200 or data == {"status": "denied"}
                or (response.status, data) == (404, {"detail": "Not Found"}), "Simulation error exposed private values")
        return {"http": response.status, "body": data}
    except (HTTPException, OSError):
        http.close()
        return {"http": 503, "body": {"status": "denied"}}


def request(origin, tls, operation, payload):
    with closing(HTTPSConnection("127.0.0.1", urlsplit(origin).port, context=tls, timeout=3)) as http:
        return exchange(http, operation, payload)


@contextmanager
def controller_core(executable):
    build = os.environ.get("FACEACCESS_QEMU_BUILD")
    if build:
        from firmware.esp32.qemu_cycle import emulated
        with emulated(Path(build),executable) as cycle:
            yield cycle.sample
        return
    with subprocess.Popen([executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, stderr=subprocess.DEVNULL) as core:
        def sample(ticks):
            core.stdin.write(" ".join(map(str, ticks))+"\n")
            core.stdin.flush()
            reply = core.stdout.readline(28).split()
            return [int(item) for item in reply] if len(reply) == 5 else None
        try:
            yield sample
        finally:
            core.stdin.close()
            try:
                core.wait(timeout=2)
            except subprocess.TimeoutExpired:
                core.kill()
                core.wait()


def run_host(connection, executable, origin, server_cert, client_cert, client_key):
    """Only the host owns the TLS client. The core receives private samples."""
    require(not any(variable.startswith("PG") for variable in os.environ), "Controller inherited database configuration")
    context = controller_context(server_cert, client_cert, client_key, trusted_time=True)
    with (
        closing(HTTPSConnection("127.0.0.1", urlsplit(origin).port, context=context, timeout=3)) as http,
        controller_core(executable) as sample,
    ):
        staged = None
        last_exchange = 0

        def dispatch(operation, **fields):
            nonlocal staged, last_exchange
            if operation == "identity":
                staged = None
                previous = http.sock
                result = exchange(http,"identity",{})
                return dict(result, retained=previous is not None and http.sock is previous)
            if operation == "disconnect":
                staged = None
                http.close()
                return True
            if operation == "sample":
                # The controller core has no authority to cache or replay a network receipt.
                receipt, staged = staged, None
                ticks = fields["ticks"]
                if len(ticks) != 12 or any(type(item) is not int or not 0 <= item < 2**64 for item in ticks):
                    return None
                if ticks[9] != 0:
                    now = monotonic_ns()
                    if receipt is not None and fields.get("at_deadline"):
                        now = max(now, receipt[3])  # private late-delivery injection
                    if (receipt is None or receipt[:3] != (fields.get("command_id"), ticks[9], fields.get("start_id"))
                            or now >= receipt[3] or not ticks[10] or http.sock is not receipt[4]
                            or http.sock is None or http.sock.fileno() < 0):
                        return None
                return sample(ticks)
            if operation in {"start", "finish"}:
                staged = None
                lose_reply = fields.pop("lose_reply", False)
                if monotonic_ns()-last_exchange >= 3_000_000_000:
                    http.close()
                result = exchange(http, operation, fields)
                last_exchange = monotonic_ns()
                if lose_reply and result["http"] == 200:
                    http.close()
                    return {"http": 503, "body": {"status": "denied"}}
                if operation == "start" and result["http"] == 200:
                    expires_ns = result["body"]["deadline_ns"]
                    if monotonic_ns() >= expires_ns:
                        return {"http": 403, "body": {"status": "denied"}}
                    # One TLS client per enrolled controller and immutable point.
                    direction = {"OPEN": 1, "CLOSE": 2, "STOP": 3}[result["body"]["operation"]]
                    staged = fields["command_id"], direction, result["body"]["start_id"], expires_ns, http.sock
                return result
            return None

        serve(connection, dispatch, request_limit=1024, response_limit=512)


def start_host(f, executable, origin, certificates, paths):
    # Give the test controller TLS files, executable and nothing from libpq.
    environment = {key: value for key, value in os.environ.items() if key.startswith("PG")}
    for key in environment:
        del os.environ[key]
    try:
        local, remote = mp.get_context("spawn").Pipe()
        try:
            child = f.stack.enter_context(process(run_host, (remote, str(executable), origin, certificates.server, *paths)))
        except BaseException:
            local.close()
            raise
        finally:
            remote.close()
        f.stack.callback(local.close)
        return PrivateClient(local), local, child
    finally:
        os.environ.update(environment)


def enroll_controller(f, certificates, origin, point):
    item = change(f, "devices/register", 201, access_point_id=point, device_type="GATE_CONTROLLER", name="Software controller")
    context, fingerprint, paths = certificates.client(f.org, item["device_id"], include_paths=True)
    token = change(f, "devices/authorize-enrollment", 201, device_id=item["device_id"],
                   expected_revision=item["revision"], fingerprint=fingerprint)
    device_call(f, origin, context, "enroll", 204, {"enrollment_secret": token["enrollment_secret"]})
    return item["device_id"], context, paths


def observed_gate(connection, options):
    from backend import software_gate

    def observe(link, dispatch, **limits):
        def operation(**fields):
            try:
                return dispatch(**fields)
            except Exception as error:
                print(f"85 worker denied ({type(error).__name__}, {getattr(error, 'sqlstate', None)})", flush=True)
                raise

        serve(link, operation, **limits)

    execute = software_gate._routine

    lose_second = os.environ.get("FACEACCESS_TEST_PROFILE") == "141"
    start_count = 0

    def trace(database, name, values):
        nonlocal start_count
        if lose_second and name == "start_gate_simulation":
            start_count += 1
            if start_count == 2:
                # Acknowledgement already committed. Lose the worker response
                # before the second CLOSE can acquire a movement receipt.
                raise ConnectionError("Lost acknowledgement")
        result = execute(database, name, values)
        if name.startswith("acknowledge") and result == "ACKNOWLEDGED":
            count = database.execute("""SELECT pg_stat_get_xact_tuples_inserted(c.oid)
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='faceaccess' AND c.relname='audit_log'""").fetchone()[0]
            print(f"85 acknowledgement write count: {count}", flush=True)
        elif name == "start_gate_simulation":
            print(f"85 start receipt present: {result is not None}", flush=True)
        return result

    with patch.object(software_gate, "serve", observe), patch.object(software_gate, "_routine", trace):
        run_software_gate(connection, options)


def diagnostics_checks(f, certificates, origin, peers, point, worker):
    device, tls, _ = enroll_controller(f, certificates, origin, point)
    device_call(f, origin, tls, "test-recognition-peer", 200, {})
    peer = peers[-1]
    clock = [monotonic_ns()]
    probes = []
    dropped = []
    outage = [False]
    retired = [False]

    def probe():
        probes.append(clock[0])
        if outage[0]:
            raise OSError("simulated transport outage")
        if retired[0]:
            device_call(f, origin, tls, "identity", 403, {})
            return {}
        return device_call(f, origin, tls, "identity", 200, {})

    class LostReceipt:
        def call(self, operation, **fields):
            result = worker.call(operation, **fields)
            if not dropped:
                dropped.append(result)
                raise OSError("simulated lost observation reply")
            return result

    reporter = bind_controller_diagnostics(peer, point, probe, LostReceipt(), clock=lambda: clock[0])
    observation = Observation(uuid4(), "OBSTACLE_DETECTED", clock[0])
    require(reporter.offer(observation) and not reporter.offer(observation), "Pending replay entered the diagnostics buffer")
    require(not reporter.offer(replace(observation, event_id=uuid4(), sampled_ns=clock[0]-LIFETIME_NS)),
            "Observation at its deadline was queued")
    require(not reporter.offer(replace(observation, event_id=uuid4(), sampled_ns=clock[0]+1)),
            "Future observation was queued")
    reporter.pump()
    require(dropped == [True] and reporter.health() == {"link": "OFFLINE", "pending": 1}, "Lost reply recovery did not queue one retry")
    reporter.pump()
    require(len(probes) == 1, "Probe backoff did not hold")
    clock[0] += RETRY_NS
    reporter.pump()
    require(reporter.health() == {"link": "ONLINE", "pending": 0}, "Exact replay did not reconcile after reconnect")
    require(not reporter.offer(replace(observation, kind="EMERGENCY_EGRESS")), "Recent ID accepted a substituted event")
    history = rows(f, """SELECT access_point_id,device_id,event_type,provenance,gate_command_id FROM faceaccess.gate_event
        WHERE organization_id=%s AND event_id=%s""", f.org, observation.event_id)
    require(history == [dict(access_point_id=point, device_id=device, event_type="OBSTACLE_DETECTED",
                             provenance="SIMULATED", gate_command_id=None)], "Observation receipt produced unexpected history")

    fields = dict(org=peer.organization, device=peer.device, fingerprint=peer.fingerprint,
                  certificate_expiry=peer.expires.isoformat(), event_id=str(observation.event_id),
                  kind=observation.kind, sampled_ns=monotonic_ns())
    require(worker.call("observe", **(fields | {"org": f.foreign.organization_id})) is False, "Foreign tenant reported an observation")
    require(worker.call("observe", **(fields | {"device": device+10000})) is False, "Substituted device reported an observation")
    require(worker.call("observe", **(fields | {"certificate_expiry": (peer.not_before-timedelta(seconds=1)).isoformat()})) is False,
            "Expired peer reported an observation")
    require(worker.call("observe", **(fields | {"kind": "EMERGENCY_EGRESS"})) is False, "History accepted a changed receipt")
    require(worker.call("observe", **(fields | {"sampled_ns": monotonic_ns()-LIFETIME_NS})) is False,
            "Private worker accepted a stale message")

    for _ in range(BUFFER_LIMIT):
        require(reporter.offer(Observation(uuid4(), "PASSAGE_DETECTED", clock[0])), "Buffer did not accept its bounded capacity")
    require(not reporter.offer(Observation(uuid4(), "PASSAGE_DETECTED", clock[0])), "Buffer grew beyond its limit")
    outage[0] = True
    clock[0] += RETRY_NS
    reporter.pump()
    require(reporter.health() == {"link": "OFFLINE", "pending": BUFFER_LIMIT}, "Outage lost unexpired observations")
    clock[0] += LIFETIME_NS
    outage[0] = False
    reporter.pump()
    require(reporter.health() == {"link": "ONLINE", "pending": 0}, "Expired backlog survived reconnect")

    current = [0]
    attempts = []
    exact_peer = dict(organization_id=f.org, device_id=device, access_point_id=point, device_type="GATE_CONTROLLER")
    limited = ControllerDiagnostics((f.org, device, point), lambda: exact_peer,
                                    lambda event: attempts.append(event.event_id), clock=lambda: current[0])
    require(limited.offer(Observation(uuid4(), "PASSAGE_DETECTED", 0)), "Retry fixture refused a fresh observation")
    for _ in range(MAX_ATTEMPTS + 2):
        limited.pump()
        current[0] += 1_000_000_000
    require(len(attempts) == MAX_ATTEMPTS and len(set(attempts)) == 1 and limited.health()["pending"] == 0,
            "Uncertain reports exceeded the retry cap or changed identity")

    revision = rows(f, "SELECT revision FROM faceaccess.device WHERE organization_id=%s AND device_id=%s", f.org, device)
    change(f, "devices/retire", device_id=device, expected_revision=revision[0]["revision"])
    retired[0] = True
    clock[0] += RETRY_NS
    reporter.pump()
    require(reporter.health() == {"link": "DENIED", "pending": 0}, "Revoked controller was reported online")
    require(worker.call("observe", **(fields | {"sampled_ns": monotonic_ns()})) is False, "Revoked peer reconciled a report")
    print("89 passed: authenticated health, bounded recovery, tenant/device isolation, replay and simulated history", flush=True)


def verify_controller_identity(f, certificates, origin, point, controller, host, wrong_point):
    expected = dict(organization_id=f.org,device_id=controller,access_point_id=point,
                    device_type="GATE_CONTROLLER")
    for reconnect in (False, True):
        if reconnect:
            require(host.call("disconnect"), "Disconnect failed")
        require(host.call("identity")==dict(http=200,body=expected,retained=False),
                "Enrolled controller identity differed")
    _, _, expired = certificates.client(f.org,controller,expired=True,include_paths=True)
    expired_tls = controller_context(certificates.server,*expired,trusted_time=True)
    impostor, _ = certificates.client(f.org,controller)
    foreign, _ = certificates.client(f.foreign.organization_id,controller)
    command = change(f,"gate-commands/manual",access_point_id=point,operation="OPEN",
                     reason="AUTHORIZED_VISITOR")["command_id"]
    for context, status in ((expired_tls,503),(impostor,403),(foreign,403),(wrong_point,403)):
        require(request(origin,context,"start",{"command_id":command})["http"]==status,
                "Invalid certificate or authority accepted")
    ticks = [0,0,2,1,0,1,1,0,0,0,1,0]
    require(host.call("sample",ticks=ticks)==[0,0,0,0,0],"Firmware boot not inhibited")
    require(host.call("sample",ticks=ticks[:9]+[1,1,0],command_id=command) is None,
            "Unbound OPEN crossed controller boundary")
    revision = f.call("devices/get",device_id=controller)["revision"]
    require(host.call("identity")["body"]==expected,"Live identity unavailable")
    change(f,"devices/retire",device_id=controller,expected_revision=revision)
    denied = dict(http=403,body={"status":"denied"})
    require(host.call("identity")==dict(denied,retained=True),"Retained channel escaped revocation")
    require(host.call("disconnect") and host.call("identity")==dict(denied,retained=False),
            "Fresh channel escaped revocation")
    require(host.call("start",command_id=command)==denied,"Revoked controller started a command")
    require(host.call("sample",ticks=[20,20,*ticks[2:]])==[0,0,0,0,0],"Rejected peer initiated motion")
    require(rows(f, """SELECT status FROM faceaccess.gate_command WHERE organization_id=%s AND command_id=%s""",
                 f.org,UUID(command)) == [{"status":"CANCELLED"}], "Retired controller retained OPEN")
    require(not rows(f,"SELECT 1 FROM faceaccess.gate_event WHERE organization_id=%s",f.org),
            "Unauthorized gate event")
    print("137 passed: host TLS identity, reconnect, expired leaf, scope, live revocation and inhibited core",flush=True)


def exercise(port, admin, executable):
    for role in ("software_gate", "recognition_reader", "biometric_authorization", "terminal_setup", "terminal_evidence",
                 "terminal_verify", "terminal_proof", "access_decision"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    require(executable.is_file(), "Compiled host controller required")
    with api_fixture(port, admin, facilities=True, devices=True, permissions=True, manual_gate=True) as f:
        user, password, _ = enrollment(f, port)
        uid = user["user_id"]
        gate_options = worker_options(port, "software_gate", "85")
        link, worker = start(f, observed_gate, (gate_options,))
        gate_link = SimpleNamespace(call=link.call)
        certificates, origin, *_ = start_terminal(f, port, software_gate=gate_link)
        disabled, disabled_origin, diagnostic_peers = camera_listener(f)
        site = change(f, "facilities/locations/create", 201, name="Software controller site", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Zone", description=None)["zone_id"]
        point, other = (change(f, "facilities/access-points/create", 201, zone_id=zone, name=name, type="GATE")["access_point_id"]
                        for name in ("Point", "Other point"))
        controller, tls, paths = enroll_controller(f, certificates, origin, point)
        _, wrong_point, _ = enroll_controller(f, certificates, origin, other)
        terminal = enroll_terminal(f, certificates, origin, point)
        digest = change(f, "access-permissions/create", 201, zone_id=zone, user_id=uid, **_UNBOUNDED)
        host, transport, child = start_host(f, executable, origin, certificates, paths)
        if os.environ.get("FACEACCESS_TEST_PROFILE") == "137":
            require(os.environ.get("FACEACCESS_QEMU_BUILD"), "Emulator profile required")
            verify_controller_identity(f,certificates,origin,point,controller,host,wrong_point)
            transport.close()
            child.join(5)
            require(child.exitcode == 0, "Emulated controller failed to exit")
            return
        emulated = bool(os.environ.get("FACEACCESS_QEMU_BUILD"))
        if os.environ.get("FACEACCESS_TEST_PROFILE") == "138":
            require(emulated, "Missing QEMU target")
        time = -20 if emulated else 10
        starts = {}
        moving_receipt = None
        feedback = {}
        outcomes = {2:"OPENED", 3:"CLOSED", 4:"STOPPED", 5:"OBSTACLE", 6:"FAULT", 7:"BUSY"}

        def sample(*, opened=False, closed=False, command=0, command_id=None, reset=False, clear=2, connected=True, egress=False):
            nonlocal time
            time += 20 if emulated else 10
            return exchange_sample([time, time, clear, 1, int(opened), int(closed), 1, 0,
                                    int(egress), command, int(connected), int(reset)],command_id)

        def exchange_sample(ticks, command_id):
            nonlocal moving_receipt
            receipt = (command_id, starts.pop(command_id, None))
            result = host.call("sample", ticks=ticks, command_id=command_id, start_id=receipt[1])
            require(isinstance(result, list) and len(result) == 5, "Controller did not emit a bounded result")
            # The core can complete an interrupted movement and a new STOP on
            # the same sample. Keep their original host-side correlations distinct.
            motion, disposition = result[2:4]
            if motion:
                require(moving_receipt is not None, "Uncorrelated motion outcome")
                feedback[moving_receipt] = outcomes[motion]
                moving_receipt = None
            if disposition == 1:
                require(moving_receipt is None and all(receipt), "Uncorrelated movement start")
                moving_receipt = receipt
            elif disposition:
                require(all(receipt), "Uncorrelated command outcome")
                feedback[receipt] = outcomes[disposition]
            return result

        def proof():
            request_id = str(uuid4())
            item = post(f, origin, terminal.context, "/device/password/verify",
                        dict(request_id=request_id, username="access-visitor", password=password), 200)
            return dict(attempt_id=item["attempt_id"], request_id=request_id)

        def automatic():
            verified = proof()
            decision = call(port, "access_decision", "software_gate_password", "authorize_terminal_access_with_simulated_command",
                (f.org, terminal.id, bytes.fromhex(terminal.fingerprint), datetime.fromisoformat(terminal.until),
                 UUID(verified["attempt_id"]), UUID(verified["request_id"])))
            require(decision is not None and decision["result"] == "GRANTED", "Verified password proof did not authorize")
            command = command_for(f, decision["decision_id"])
            require(len(command) == 1 and command[0]["authentication_method"] == "PASSWORD", "Missing password command")
            return str(command[0]["command_id"])

        def manual(operation):
            reason = {"OPEN": "AUTHORIZED_VISITOR", "CLOSE": "SECURE_AREA", "STOP": "UNEXPECTED_MOVEMENT"}[operation]
            return change(f, "gate-commands/manual", access_point_id=point, operation=operation, reason=reason)["command_id"]

        def start_command(command, operation):
            before = monotonic_ns()
            receipt = host.call("start", command_id=command)
            if receipt["http"] != 200:
                states = rows(f, """SELECT status,round(extract(epoch FROM expires_at-clock_timestamp())*1000) AS left_ms,
                    round(extract(epoch FROM expires_at-requested_at)*1000) AS initial_ms FROM faceaccess.gate_command
                    WHERE organization_id=%s AND command_id=%s""", f.org, UUID(command))
                print(f"85 denied {operation}: HTTP {receipt['http']}, elapsed {(monotonic_ns()-before)//1000000} ms, gate state {states}", flush=True)
            require(receipt["http"] == 200 and receipt["body"]["operation"] == operation,
                    f"Expected a fresh scoped {operation} start, HTTP {receipt['http']}")
            starts[command] = receipt["body"]["start_id"]
            return starts[command]

        def finish(command, start_id, result, expected, *, lose_reply=False):
            # Only a lost, never-dispatched start can be reconciled as a host fault.
            observed = feedback.pop((command,start_id), None)
            if observed is None:
                require(result == "FAULT" and moving_receipt is None, "Missing controller feedback")
                observed = "FAULT"
            require(observed == result, "Controller feedback mismatch")
            fields = dict(command_id=command, start_id=start_id, event_id=str(uuid4()), result=observed)
            exact = {"http": 200, "body": {"status": expected}}
            first = host.call("finish", **fields, lose_reply=lose_reply)
            require((first["http"] == 503 if lose_reply else first == exact) and host.call("finish", **fields) == exact,
                    "Exact result or its reconciliation differed")
            require(host.call("finish", **(fields | {"event_id": str(uuid4())}))["http"] == 403,
                    "Different outcome correlation was accepted")
            return fields

        if os.environ.get("FACEACCESS_TEST_PROFILE") in ("139","141","143"):
            from integrated_load import verify
            require(emulated, "Load requires QEMU")
            def restart():
                nonlocal host,transport,child
                transport.close()
                child.join(5)
                require(child.exitcode == 0, "Previous emulated controller did not exit")
                host,transport,child = start_host(f,executable,origin,certificates,paths)
                return host

            verify(f,controller,point,exchange_sample,manual,start_command,finish,host,restart)
            require(not feedback and moving_receipt is None and not starts,"Incomplete load correlation")
            transport.close()
            child.join(5)
            require(child.exitcode == 0,"Load controller shutdown")
            return

        def capture_automatic(issue, method):
            # Observe the committed command as soon as it is visible. The source and
            # controller are separate workloads with independent response latency.
            watermark = rows(f, "SELECT coalesce(max(gate_command_id),0) AS id FROM faceaccess.gate_command WHERE organization_id=%s",
                             f.org)[0]["id"]
            with ThreadPoolExecutor(max_workers=1) as executor:
                source = executor.submit(issue)
                deadline = monotonic_ns() + 8_000_000_000
                command_rows = []
                while monotonic_ns() < deadline:
                    command_rows = rows(f, """SELECT command_id FROM faceaccess.gate_command WHERE organization_id=%s
                        AND access_point_id=%s AND gate_command_id>%s AND source='AUTOMATIC'""", f.org, point, watermark)
                    if command_rows or source.done():
                        break
                    sleep(.01)
                if not command_rows:
                    source.result()
                    command_rows = rows(f, """SELECT command_id FROM faceaccess.gate_command WHERE organization_id=%s
                        AND access_point_id=%s AND gate_command_id>%s AND source='AUTOMATIC'""", f.org, point, watermark)
                require(len(command_rows) == 1, f"Missing isolated {method} command")
                command = str(command_rows[0]["command_id"])
                receipt = start_command(command, "OPEN")
                require(sample(closed=True, command=1, command_id=command)[1] == 1 and sample(opened=True)[2] == 2,
                        f"Controller {method} OPEN failed")
                return command, receipt, source.result()

        if emulated:
            require(sample(closed=True)[:2] == [0,0], "Unqualified boot sample released inhibition")
        require(sample(closed=True, reset=True)[:2] == [1, 0], "Physical output was not inhibited after reset")
        unbound = host.call("sample", ticks=[time, time, 2, 1, 0, 1, 1, 0, 0, 1, 1, 0], command_id=str(uuid4()))
        require(unbound is None, "A command without a fresh receipt reached the controller")
        off_controller = enroll_terminal(f, disabled, disabled_origin, point, "TERMINAL")
        require(request(disabled_origin, off_controller.context, "start", {"command_id": str(uuid4())})["http"] == 404,
                "Default device composition exposed the simulation endpoint")
        permission_denied(port, "software_gate", "SELECT * FROM faceaccess.gate_command")
        permission_denied(port, "software_gate", "SET ROLE faceaccess_gate_outcome_owner")

        fake_tenant, _ = certificates.client(f.foreign.organization_id, controller)
        wrong_fingerprint, _ = certificates.client(f.org, controller)
        require(request(origin, certificates.context(), "start", {"command_id": str(uuid4())})["http"] == 503,
                "Missing device certificate reached a command")
        require(host.call("start", command_id=str(uuid4()))["http"] == 403, "Host transport warm-up did not fail closed")
        command, password_start, authorized = capture_automatic(automatic, "PASSWORD")
        require(command == authorized, "Password decision and observed command differed")
        wrong_start = dict(command_id=command, start_id=str(uuid4()), event_id=str(uuid4()), result="OPENED")
        require(request(origin, tls, "finish", wrong_start)["http"] == 403, "Substituted start correlation was accepted")
        require(request(origin, wrong_point, "finish", wrong_start | {"start_id": password_start})["http"] == 403,
                "Foreign controller submitted a simulator outcome")
        finish(command, password_start, "OPENED", "COMPLETED")
        require(host.call("start", command_id=command)["http"] == 403, "Terminal command regained a start")

        legacy = proof()
        with connect(port, SERVICE_LOGINS["access_decision"], "software_gate_legacy") as connection:
            old = api(connection, "authorize_terminal_access", (f.org, terminal.id, bytes.fromhex(terminal.fingerprint),
                datetime.fromisoformat(terminal.until), UUID(legacy["attempt_id"]), UUID(legacy["request_id"])))
        decision = old["authorize_terminal_access"]
        require(decision["result"] == "GRANTED" and not command_for(f, decision["decision_id"]), "Decision-only password queued a command")

        close = manual("CLOSE")
        close_start = start_command(close, "CLOSE")
        require(sample(opened=True, command=2, command_id=close)[1] == 2, "Controller close did not start")
        saturated = ControllerDiagnostics((f.org, controller, point), lambda: None, lambda event: None)
        for index in range(BUFFER_LIMIT + 1):
            require(saturated.offer(Observation(uuid4(), "EMERGENCY_EGRESS", monotonic_ns())) == (index < 8),
                    "Diagnostic admission bound changed")
        stop = manual("STOP")
        stop_start = start_command(stop, "STOP")
        require(sample(command=3, command_id=stop)[2:4] == [4, 4], "STOP did not interrupt local movement")
        require(saturated.health()["pending"] == 8, "STOP depended on draining diagnostics")
        finish(close, close_start, "STOPPED", "FAILED")
        finish(stop, stop_start, "STOPPED", "COMPLETED")
        require(sample(opened=True, reset=True)[0] == 2, "Deliberate reset required endpoint proof")
        close = manual("CLOSE")
        close_start = start_command(close, "CLOSE")
        require(sample(opened=True, clear=1, command=2, command_id=close)[3] == 5, "Blocked closing returned a movement intent")
        finish(close, close_start, "OBSTACLE", "FAILED")

        if emulated:
            require(sample(opened=True)[:2] == [2,0], "Obstacle recovery skipped clear qualification")
        require(sample(closed=True, reset=True)[0] == 1, "Synthetic endpoint reset failed")
        consent = grant_consent(f, port, uid)
        key = AESGCM.generate_key(bit_length=256)
        insert_template(f, key, uid, consent, pack("<128f", 1, *([0]*127)))
        camera_certs, camera_origin, peers = camera_listener(f)
        camera = device_peer(f, camera_certs, camera_origin, peers, point, "CAMERA")
        require(host.call("start", command_id=str(uuid4()))["http"] == 403, "Face source warm-up did not fail closed")
        facial, facial_start, face = capture_automatic(lambda: call(port, "biometric_authorization", "software_gate_face",
            "authorize_facial_access_with_simulated_command", arguments(port, camera, uid)), "FACE")
        require(face is not None and face["result"] == "GRANTED", "Trusted synthetic facial handoff was denied")
        linked = command_for(f, face["decision_id"])
        require(len(linked) == 1 and str(linked[0]["command_id"]) == facial
                and (linked[0]["device_id"], linked[0]["origin"], linked[0]["access_point_id"], linked[0]["authentication_method"])
                == (controller, camera.device, point, "FACE"), "Biometric decision and command binding differed")
        finish(facial, facial_start, "OPENED", "COMPLETED")

        stale = automatic()
        require(request(origin, tls, "start", {"command_id": stale, "access_point_id": other})["http"] == 422,
                "Caller selected an access point")
        for context in (wrong_point, fake_tenant, wrong_fingerprint, terminal.context):
            require(request(origin, context, "start", {"command_id": stale})["http"] == 403, "Foreign device started a command")
        change(f, "access-permissions/suspend", permission_id=digest["permission_id"], expected_updated_at=digest["updated_at"])
        require(host.call("start", command_id=stale)["http"] == 403, "Stale authorization reached the controller")
        expired = manual("OPEN")
        require(host.call("disconnect"), "Expiry disconnect failed")
        sleep(2.05)
        require(host.call("start", command_id=expired)["http"] == 403, "Expired command started")

        earlier = manual("OPEN")
        certificate = x509.load_pem_x509_certificate(Path(paths[0]).read_bytes())
        with connect(port, SERVICE_LOGINS["software_gate"], "85_lost_ack") as connection:
            acknowledgement = api(connection, "acknowledge_simulated_manual", (f.org, controller,
                certificate.fingerprint(hashes.SHA256()), certificate.not_valid_after_utc, UUID(earlier)))
            require(acknowledgement["acknowledge_simulated_manual"] == "ACKNOWLEDGED", "Missing uncertain acknowledgement fixture")
        require(host.call("start", command_id=earlier)["http"] == 403, "A previously committed acknowledgement released a start")

        with connect(port, admin, "85_contention") as connection:
            connection.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
            require(host.call("start", command_id=earlier)["http"] == 403, "Busy tenant did not reject without queueing")

        worker.terminate()
        worker.join(5)
        require(not worker.is_alive(), "Fault injection did not stop the adapter")
        unavailable = manual("OPEN")
        require(host.call("start", command_id=unavailable)["http"] == 503, "Worker outage acknowledged a command")
        require(sample(opened=True, connected=False, egress=True)[1:] == [0, 0, 0, 1],
                "Worker outage interfered with the independent release indication")
        replacement_link, _ = start(f, run_software_gate, (gate_options,))
        gate_link.call = replacement_link.call
        require(sample(closed=True, reset=True)[0] == 1, "Local position proof failed after outage")
        require(host.call("start", command_id=str(uuid4()))["http"] == 403, "Fresh worker did not recover fail-closed")
        resumed = manual("OPEN")
        resumed_start = start_command(resumed, "OPEN")
        require(sample(closed=True, command=1, command_id=resumed)[1] == 1 and sample(opened=True)[2] == 2,
                "A fresh manual OPEN failed after recovery")
        ticks = [time, time, 2, 1, 1, 0, 1, 0, 0, 2, 1, 0]
        require(host.call("sample", ticks=ticks[:9]+[1, 1, 0], command_id=resumed, start_id=resumed_start) is None,
                "A consumed receipt reached the core twice")
        finish(resumed, resumed_start, "OPENED", "COMPLETED", lose_reply=True)

        faults = ("disconnect", "start_id", "operation", "command_id", "deadline")
        for fault in faults:
            rejected = manual("CLOSE")
            original = start_command(rejected, "CLOSE")
            fields = dict(ticks=ticks, command_id=rejected, start_id=starts.pop(rejected))
            if fault == "disconnect":
                require(host.call("disconnect"), "Link did not close")
            elif fault == "operation":
                fields["ticks"] = ticks[:9]+[1, 1, 0]
            elif fault == "deadline":
                fields["at_deadline"] = True
            else:
                fields[fault] = str(uuid4())
            require(host.call("sample", **fields) is None and
                    host.call("sample", ticks=ticks, command_id=rejected, start_id=original) is None,
                    "Invalid or stale delivery left an executable receipt")
            require(host.call("start", command_id=rejected)["http"] == 403, "Duplicate command restaged")
            finish(rejected, original, "FAULT", "FAILED")
        require(sample(opened=True)[1] == 0, "Transport recovery initiated motion")

        # Interrupt simulated motion on the first observed offline sample.
        interruptions = []
        for operation, direction in (("CLOSE", 2), ("OPEN", 1)):
            opening = operation == "OPEN"
            require(sample(opened=not opening, closed=opening, reset=True)[0] == (1 if opening else 2),
                    "Recovery lacked a proved origin")
            moving = manual(operation)
            sid = start_command(moving, operation)
            require(sample(opened=not opening, closed=opening, command=direction, command_id=moving)[1] == direction
                    and sample()[1] == direction, "Remote motion did not reach travel")
            require(host.call("disconnect"), "Transport loss injection failed")
            require(sample(connected=False)[:3] == [5, 0, 4] and sample()[:3] == [5, 0, 0],
                    "Remote motion survived disconnection or resumed automatically")
            require(host.call("start", command_id=moving)["http"] == 403, "Reconnect repeated a start")
            fields = dict(command_id=moving, start_id=sid, event_id=str(uuid4()), result="STOPPED")
            for peer in (wrong_point, fake_tenant):
                require(request(origin, peer, "finish", fields)["http"] == 403, "Wrong peer reconciled travel")
            outcome = finish(moving, sid, "STOPPED", "FAILED", lose_reply=True)
            require(host.call("finish", **(outcome | {"result": "FAULT"}))["http"] == 403,
                    "Altered interruption reconciled")
            interruptions.append(moving)

        # Discard a real unconsumed start with the entire host process.
        require(sample(opened=True, reset=True)[0] == 2, "Missing endpoint after interruption")
        staged = manual("CLOSE")
        sid = start_command(staged, "CLOSE")
        transport.close()
        child.join(5)
        require(child.exitcode == 0, "Host did not exit cleanly")
        host, transport, child = start_host(f, executable, origin, certificates, paths)
        if emulated:
            time = -20  # the newly booted image has a fresh simulation clock
        require(host.call("sample", ticks=ticks, command_id=staged, start_id=starts.pop(staged)) is None
                and host.call("start", command_id=staged)["http"] == 403,
                "Reboot accepted a staged receipt")
        require(sample(opened=True)[:2] == [0, 0], "Restart was not inhibited")
        finish(staged, sid, "FAULT", "FAILED")
        require(sample(opened=True, reset=True)[0] == 2, "Deliberate recovery failed")
        fresh = manual("CLOSE")
        fresh_id = start_command(fresh, "CLOSE")
        require(sample(opened=True, command=2, command_id=fresh)[1] == 2 and sample(closed=True)[2] == 3,
                "Newly authorized motion failed after recovery")
        finish(fresh, fresh_id, "CLOSED", "COMPLETED")

        pending = manual("OPEN")
        with audit_failure(f.observer, "step63_manual_ack"):
            require(host.call("start", command_id=pending)["http"] == 503, "Failed acknowledgement audit released a start")
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: request(origin, tls, "start", {"command_id": pending}), range(2)))
        successful = [item["body"] for item in results if item["http"] == 200]
        require(len(successful) == 1, "Competing simulated starts did not produce exactly one receipt")
        lost = successful[0]["start_id"]
        replacement, replacement_pipe, replacement_child = start_host(f, executable, origin, certificates, paths)
        require(replacement.call("start", command_id=pending)["http"] == 403, "Restart replayed an uncertain start")

        revision = rows(f, "SELECT revision FROM faceaccess.device WHERE organization_id=%s AND device_id=%s", f.org, controller)
        change(f, "devices/retire", device_id=controller, expected_revision=revision[0]["revision"])
        device_call(f, origin, tls, "identity", 403, {})
        require(host.call("finish", command_id=pending, start_id=lost, event_id=str(uuid4()), result="OPENED")["http"] == 403,
                "Revoked credentials could still report an outcome")
        require(host.call("disconnect") and host.call("start", command_id=pending)["http"] == 403,
                "Retired peer regained authority on reconnect")
        def transitions(command):
            counts = rows(f, """SELECT count(*) FILTER (WHERE a.action='step63_manual_ack') AS ack,
                count(*) FILTER (WHERE a.action='step64_simulation_start') AS started,
                count(*) FILTER (WHERE a.action='step64_simulation_result') AS finished
                FROM faceaccess.gate_command g JOIN faceaccess.audit_log a ON a.organization_id=g.organization_id
                AND a.target_type='gate_command' AND a.target_id=g.gate_command_id
                WHERE g.organization_id=%s AND g.command_id=%s""", f.org, UUID(command))[0]
            return counts["ack"], counts["started"], counts["finished"]

        require(transitions(unavailable) == (0, 0, 0) and transitions(earlier) == (1, 0, 0)
                and transitions(pending) == (1, 1, 0), "Loss boundary changed protected counts")
        for completed in (*interruptions, staged, fresh, resumed):
            require(transitions(completed) == (1, 1, 1), "Interrupted or recovered command did not reconcile")
        evidence = rows(f, """SELECT e.event_type,e.provenance,g.source FROM faceaccess.gate_event e
            JOIN faceaccess.gate_command g USING (organization_id,gate_command_id) WHERE e.organization_id=%s ORDER BY e.gate_event_id""", f.org)
        require([(row["event_type"], row["provenance"], row["source"]) for row in evidence] == [
            ("GATE_OPENED", "SIMULATED", "AUTOMATIC"), ("GATE_STOPPED", "SIMULATED", "MANUAL"),
            ("GATE_STOPPED", "SIMULATED", "MANUAL"), ("OBSTACLE_DETECTED", "SIMULATED", "MANUAL"),
            ("GATE_OPENED", "SIMULATED", "AUTOMATIC"), ("GATE_OPENED", "SIMULATED", "MANUAL")
        ] + [("GATE_FAULT", "SIMULATED", "MANUAL")] * len(faults) + [
            ("GATE_STOPPED", "SIMULATED", "MANUAL"), ("GATE_STOPPED", "SIMULATED", "MANUAL"),
            ("GATE_FAULT", "SIMULATED", "MANUAL"), ("GATE_CLOSED", "SIMULATED", "MANUAL")],
            "Gate history did not match exact software outcomes")
        receipts = rows(f, """SELECT action,count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s
            AND action IN ('step64_simulation_start','step64_simulation_result') GROUP BY action""", f.org)
        require({row["action"]: row["n"] for row in receipts} == {"step64_simulation_start": 11+len(faults), "step64_simulation_result": 10+len(faults)},
                "Replay or outage changed durable receipt counts")
        print("143 passed: both interrupted directions, staged restart, reconnect and audit reconciliation", flush=True)
        print("138 passed: correlated one-use receipts, link loss, delay, substitution, STOP and lost finish", flush=True)
        require(not feedback and moving_receipt is None, "Unconsumed controller feedback")
        profile = Path(os.environ["FACEACCESS_QEMU_BUILD"]).name if emulated else "native"
        print(f"85 passed: {profile} core and host TLS 1.3, automatic face/password and manual commands, isolation, expiry, replay, rollback and recovery", flush=True)
        counts_sql = """SELECT (SELECT count(*) FROM faceaccess.access_log WHERE organization_id=%s) AS decisions,
            (SELECT count(*) FROM faceaccess.gate_command WHERE organization_id=%s) AS commands"""
        baseline = rows(f, counts_sql, f.org, f.org)
        diagnostics_checks(f, disabled, disabled_origin, diagnostic_peers, other, replacement_link)
        require(rows(f, counts_sql, f.org, f.org) == baseline, "Diagnostics granted access or created a command")
        for pipe, engine in ((transport, child), (replacement_pipe, replacement_child)):
            pipe.close()
            engine.join(5)
            require(engine.exitcode == 0, "Controller subprocess cleanup failed")


if __name__ == "__main__":
    try:
        exercise(int(sys.argv[1]), sys.argv[2], Path(sys.argv[3]))
    except Exception as error:
        import traceback

        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"85 assertion failed: {error}", file=sys.stderr)
        else:
            print(f"85 failed safely ({type(error).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
