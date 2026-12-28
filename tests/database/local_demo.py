"""Local FYP profile using only disposable infrastructure and synthetic fixtures."""

import json
import multiprocessing as mp
import os
import socketserver
import ssl
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import ThreadingHTTPServer
from importlib.metadata import version
from pathlib import Path
from threading import Event, Thread
from urllib.parse import urlsplit
from urllib.request import urlopen
from uuid import uuid4

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import process, worker_options
from administrator_login_smoke import start_worker
from administrator_web_acceptance import FRONTEND, certificate_pin, provide_test_operator
from backend.activation_crypto import create_password_hash, new_token
from backend.activation_runtime import PrivateClient
from backend.administrator_web import create_administrator_web
from backend.contact_custody import contact_key_provider
from backend.device_tls import DevicePeer
from backend.face_alignment import FaceAlignment
from backend.gate_simulation import GateSimulation
from backend.initial_admin_activation import ActivationDatabase
from backend.notification_delivery import LocalSMTP, LocalWhatsApp, run_notification_delivery, run_notification_receipts
from backend.notification_preferences import create_notification_subject_web, run_notification_identity, run_notification_service
from backend.recognition_pipeline import isolated_recognition
from backend.subject_web import create_subject_web
from backend.terminal_web import create_terminal_web
from biometric_management_smoke import change, subject_provider
from facial_enrollment_smoke import start_enrollment
from notification_delivery_acceptance import SMTPFixture, WhatsAppFixture, running
from notification_preferences_acceptance import inbox_worker, start
from terminal_password_smoke import enroll_terminal, start_subjects, start_terminal
from tests.vision.synthetic_faces import challenge_frames, portrait
from user_management_api_smoke import api_fixture, tls_server


def verify_prerequisites():
    require(sys.version_info[:3] == (3, 11, 9), "Python 3.11.9 is required")
    root = FRONTEND.parent / "backend"
    for path in root.glob("requirements*.txt"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            package, expected = line.split()[0].split("==")
            require(version(package.split("[")[0]) == expected, "A pinned Python dependency differs")
    FaceAlignment.from_directory(Path(os.environ["FACEACCESS_VISION_MODELS"]))


def delivery_fixtures(f, port, user, phrase):
    channels = {f.org: ("EMAIL", "WHATSAPP")}
    account = {"reviewer": (f.org, user, create_password_hash(phrase))}
    identity, _ = start(f, run_notification_identity, (account,))
    preferences, _ = start(f, run_notification_service, (worker_options(port, "notify_preferences", "demo"),
        "notify_preferences"), {"channels": channels})
    history, _ = start(f, run_notification_service, (worker_options(port, "notify_history", "demo"), "notify_history"))
    messages = mp.get_context("spawn").Queue(maxsize=16)
    f.stack.callback(messages.close)
    sink, inbox = mp.Pipe()
    read, provider = mp.Pipe()
    f.stack.enter_context(process(inbox_worker, (inbox, messages)))
    f.stack.enter_context(process(contact_key_provider, (provider, f.key, f.key_ref), {"open_only": True}))
    inbox.close()
    provider.close()
    verifier, _ = start(f, run_notification_service, (worker_options(port, "notify_verify", "demo"), "notify_verify"),
                        {"channels": channels, "inbox": sink, "custody": read})
    sink.close()
    read.close()
    smtp = f.stack.enter_context(running(socketserver.ThreadingTCPServer(("127.0.0.1", 0), SMTPFixture)))
    smtp.received = []
    whatsapp = f.stack.enter_context(running(ThreadingHTTPServer(("127.0.0.1", 0), WhatsAppFixture)))
    whatsapp.calls, whatsapp.status, whatsapp.token = [], 200, uuid4().hex
    routes = {f.org: {"EMAIL": LocalSMTP("demo-email", smtp.server_address[1]),
                      "WHATSAPP": LocalWhatsApp("demo-whatsapp", whatsapp.server_address[1], "1234", "v22.0", whatsapp.token)}}
    custody, provider = mp.Pipe()
    receipts, receiver = mp.Pipe()
    f.stack.enter_context(process(contact_key_provider, (provider, f.key, f.key_ref), {"open_only": True}))
    f.stack.enter_context(process(run_notification_receipts, (receiver, worker_options(port, "notify_receipts", "demo"))))
    provider.close()
    receiver.close()
    stop = mp.Event()
    f.stack.enter_context(process(run_notification_delivery,
        (worker_options(port, "notify_delivery", "demo"), routes, custody, receipts, stop)))
    f.stack.callback(stop.set)
    custody.close()
    receipts.close()
    return history, dict(identity=identity, preferences=preferences, verifier=verifier), messages, smtp, whatsapp


def run_simulator(port, admin, controller, stop, obstruction, errors, lose_start=False):
    """The disposable harness supplies pending IDs. Scoped routines authorize every transition."""
    peer = (controller.organization, controller.device, bytes.fromhex(controller.fingerprint), controller.expires)
    database = ActivationDatabase(partial(connect, port, SERVICE_LOGINS["gate_outcome"], "demo_outcome"), "gate_outcome", scalar=True)
    simulator = GateSimulation(database, controller)
    try:
        with connect(port, admin, "demo_pending_fixture", autocommit=True) as reader:
            while not stop.wait(.035):
                try:
                    pending = reader.execute("""SELECT command_id,source FROM faceaccess.gate_command
                        WHERE organization_id=%s AND device_id=%s AND status='PENDING' AND expires_at>clock_timestamp()
                        ORDER BY requested_at LIMIT 4""", peer[:2]).fetchall()
                    for outcome in (*simulator.obstacle(obstruction.is_set()), *simulator.advance()):
                        simulator.record(outcome)
                    for command in pending:
                        auto = command["source"] == "AUTOMATIC"
                        role, routine = (("gate_simulator", "acknowledge_simulated_open") if auto else
                                         ("manual_gate_simulator", "acknowledge_simulated_manual"))
                        with connect(port, SERVICE_LOGINS[role], "demo_acknowledge") as connection:
                            status = api(connection, routine, (*peer, command["command_id"]))[routine]
                        if status is None:
                            continue
                        if lose_start:
                            # Commit the normal start, discard its response before any movement.
                            receipt = database.call("start_gate_simulation", *peer, command["command_id"], uuid4())
                            require(receipt is not None, "Start did not commit")
                            continue
                        _, outcomes = simulator.begin(command["command_id"])
                        for outcome in outcomes:
                            simulator.record(outcome)
                except Exception:
                    errors.set()
                    if stop.wait(.25):
                        return
    except Exception:
        errors.set()


@contextmanager
def application(port, admin, *, administrator_port=0, lose_start=False, release=None):
    roles = ("recognition_reader", "biometric_authorization", "terminal_setup", "terminal_evidence", "terminal_verify",
             "terminal_proof", "access_decision", "gate_simulator", "manual_gate_simulator", "gate_outcome",
             "notify_preferences", "notify_verify", "notify_history", "notify_delivery", "notify_receipts")
    SERVICE_LOGINS.update({role: f"fa_step43_{role}" for role in roles})
    with api_fixture(port, admin, facilities=True, subscriptions=True, permissions=True, devices=True,
                     biometrics=True, history=True, statistics=True, manual_gate=True, gate_history=True,
                     login=False, realtime=True) as f:
        if release:
            # Don't issue a mutation until cold Windows child imports have finished.
            from backend.activation_runtime import send, receive
            send(f.worker, {"operation": "unavailable_probe"})
            require(f.worker.poll(30) and receive(f.worker) == {"ok": False}, "Worker readiness")
        provide_test_operator(f)
        visitor = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic", last_name="Reviewer", username="reviewer")
        uid = visitor["user_id"]
        phrase = "Local reviewer " + new_token()
        visitor = change(f, "users/contact/write", user_id=uid, channel="EMAIL", value="reviewer@example.invalid",
                         expected_updated_at=visitor["updated_at"])
        change(f, "users/contact/write", user_id=uid, channel="WHATSAPP", value="+12025550141",
               expected_updated_at=visitor["updated_at"])
        location = change(f, "facilities/locations/create", 201, name="Demo site", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=location["location_id"], name="Demo zone", description=None)
        point = change(f, "facilities/access-points/create", 201, zone_id=zone["zone_id"], name="Demo gate", type="GATE")["access_point_id"]
        consent, control, consent_service, _ = subject_provider(f, port, {"reviewer": (uid, phrase)})
        accounts = {"reviewer": (f.org, uid, create_password_hash(phrase))}
        enrollment, _, _, enroller = start_enrollment(f, port, accounts, f.biometric_key, portrait)
        subject_clients = start_subjects(f, port, {"reviewer": (visitor, phrase)}, browser_clients=True)
        reader = worker_options(port, "recognition_reader", "demo")
        authorizer = worker_options(port, "biometric_authorization", "demo")
        passfile = os.environ.pop("PGPASSFILE")
        try:
            pipeline = f.stack.enter_context(isolated_recognition(Path(os.environ["FACEACCESS_VISION_MODELS"]),
                challenge_frames(), db_options=reader, authorization_db_options=authorizer,
                keys={(f.org, "isolated-capture"): f.biometric_key}, simulated_commands=True))
        finally:
            os.environ["PGPASSFILE"] = passfile
        decision, _ = start_worker(f.stack, port, "access_decision", f.limiter)
        certs, device_origin, *_ = start_terminal(f, port, access_decision=PrivateClient(decision), facial_recognition=pipeline)
        camera, terminal, gate = (enroll_terminal(f, certs, device_origin, point, kind)
                                  for kind in ("CAMERA", "TERMINAL", "GATE_CONTROLLER"))
        controller = DevicePeer(f.org, gate.id, gate.fingerprint, datetime.now(timezone.utc)-timedelta(minutes=1), gate.until)
        stop, obstruction, errors = Event(), Event(), Event()
        simulator = Thread(target=run_simulator, args=(port, admin, controller, stop, obstruction, errors, lose_start), daemon=True)
        simulator.start()

        def stop_simulation():
            stop.set()
            simulator.join(8)
            require(not simulator.is_alive(), "Simulator did not stop")

        f.stack.callback(stop_simulation)
        history, preferences, verification, smtp, whatsapp = delivery_fixtures(f, port, uid, phrase)
        # Finish the synthetic provisioning window before admitting any reviewer traffic.
        f.now[0] += 300
        build = release.builds[0] if release else FRONTEND / "dist"
        apps = {
            "Administrator": partial(create_administrator_web, build=build, notification_history=history,
                                     enable_gate_console=True, **f.clients),
            "Subject": partial(create_subject_web, build=build, consent_control=control, consent_provider=consent,
                               consent_worker=consent_service, enrollment_control=enrollment, enrollment_worker=enroller,
                               **subject_clients),
            "Terminal": partial(create_terminal_web, build=build, terminal_port=urlsplit(device_origin).port,
                                device_context=terminal.context, camera_context=camera.context),
            "Notifications": partial(create_notification_subject_web, build=build, **preferences),
        }
        if release:
            apps = {name: release.bind(name, app) for name, app in apps.items()}
        listeners = {name: f.stack.enter_context(tls_server(app, f.root, export_cert=True,
                     port=administrator_port if name == "Administrator" else 0)) for name, app in apps.items()}
        for origin, cert in listeners.values():
            with urlopen(origin, context=ssl.create_default_context(cadata=cert), timeout=5) as page:
                require(page.status == 200 and page.headers["Cache-Control"] == "no-store", "A protected browser interface was not ready")
        yield f, listeners, dict(phrase=phrase, verification=verification, obstruction=obstruction, errors=errors,
                                 smtp=smtp, whatsapp=whatsapp, user=uid, zone=zone["zone_id"], point=point)


def main():
    if sys.argv[1:] == ["--check"]:
        verify_prerequisites()
        return
    profile = os.environ.get("FACEACCESS_TEST_PROFILE") if sys.argv[4] == "verify" else None
    if profile == "161":
        from backend_release import run
        run(int(sys.argv[1]), sys.argv[2])
        return
    if profile == "162":
        from database_release import run
        run(int(sys.argv[1]), sys.argv[2])
        return
    if profile == "163":
        from frontend_release import run
        run(int(sys.argv[1]), sys.argv[2])
        return
    if profile == "164":
        from transport_release import run
        run(int(sys.argv[1]), sys.argv[2])
        return
    if profile == "165":
        from custody_release import run
        run(int(sys.argv[1]), sys.argv[2])
        return
    if profile == "166":
        from backup_schedule import scheduled
        from restore_acceptance import run
        from release_holds import held
        with held():
            run(int(sys.argv[1]),sys.argv[2],Path(sys.argv[5]),schedule=scheduled)
        return
    if profile == "156":
        from restore_acceptance import run
        run(int(sys.argv[1]), sys.argv[2], Path(sys.argv[5]))
        return
    if profile == "152":
        from biometric_privacy_acceptance import run
        run(int(sys.argv[1]), sys.argv[2])
        return
    if profile == "155":
        import time
        from backend.activation_runtime import SharedAdmission, _SOURCE_WINDOW

        # Separate cold coordinators. Their real admission windows elapse concurrently.
        limits = [SharedAdmission() for _ in range(4)]
        print("155 waiting for real admission readiness", flush=True)
        time.sleep(_SOURCE_WINDOW)
        from mixed_load_acceptance import run
        run(int(sys.argv[1]), sys.argv[2], limits)
        return
    if profile == "151":
        from api_boundary_acceptance import run
        run(int(sys.argv[1]), sys.argv[2])
        return
    if profile == "150":
        from administrator_login_acceptance import verify_authentication
        verify_authentication(int(sys.argv[1]), sys.argv[2])
        return
    if profile in ("149", "149-browser"):
        from tenant_boundary_acceptance import verify_isolation, verify_browser
        check = verify_browser if profile == "149-browser" else verify_isolation
        check(int(sys.argv[1]), sys.argv[2])
        return
    with application(int(sys.argv[1]), sys.argv[2], administrator_port=int(sys.argv[3]), lose_start=profile == "147") as (f, listeners, state):
        print("FaceAccess isolated simulation ready on loopback.", flush=True)
        for name, (origin, _) in listeners.items():
            print(f"{name}: {origin}", flush=True)
        if sys.argv[4] == "verify":
            from local_demo_acceptance import verify

            if profile == "148":
                from local_demo_acceptance import verify_subscription
                verify_subscription(f, listeners, state)
            elif profile == "147":
                from local_demo_acceptance import verify_rollback
                verify_rollback(f, listeners, state, int(sys.argv[1]))
            else:
                verify(f, listeners, state)
            return
        if sys.argv[4] == "smoke":
            from administrator_login_smoke import post

            origin, cert = listeners["Administrator"]
            response, _ = post(origin, ssl.create_default_context(cadata=cert), "login",
                {"organization": f.org, "username": "admin", "password": f.phrase, "code": f.otp.now()}, status=200)
            require(bool(response["access_token"]), "The local administrator login did not issue a session")
            print("Local protected administrator sign-in passed.", flush=True)
            return
        # Read only when requested. This file inherits the disposable directory's current-user ACL.
        handoff = f.root / "local-reviewer.json"
        handoff.write_text(json.dumps({"organization": f.org, "administrator": "admin", "password": f.phrase,
            "totp_seed": f.otp.secret, "subject": "reviewer", "subject_password": state["phrase"],
            "certificate_pins": [certificate_pin(cert) for _, cert in listeners.values()]}, indent=2), encoding="utf-8")
        print(f"Private synthetic sign-in instructions: {handoff}", flush=True)
        print("Press Enter to stop, or enter obstacle, clear, or inbox for the isolated fixtures.", flush=True)
        while command := input().strip().lower():
            if command == "obstacle":
                state["obstruction"].set()
            elif command == "clear":
                state["obstruction"].clear()
            elif command == "inbox":
                from queue import Empty

                try:
                    delivery = state["verification"].get(timeout=1)
                except Empty:
                    print("No verification message is waiting.", flush=True)
                else:
                    (f.root / "local-verification.json").write_text(json.dumps({"code": delivery["code"]}), encoding="utf-8")
                    print(f"Private verification code: {f.root / 'local-verification.json'}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        pass
    except Exception as error:
        print(f"Isolated startup failed ({type(error).__name__}).", file=sys.stderr)
        if isinstance(error, AssertionError):
            print(str(error), file=sys.stderr)
        import traceback

        traceback.print_tb(error.__traceback__)
        sys.exit(1)
