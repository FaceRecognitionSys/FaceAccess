"""Attended, private physical pilot. Provision only inside the disposable harness."""

import json
import os
import sys
from datetime import datetime, timezone
from functools import partial
from getpass import getpass
from pathlib import Path
from signal import SIGINT, signal
from threading import Event
from time import monotonic
from uuid import UUID, uuid4

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import worker_options
from administrator_web_acceptance import provide_test_operator
from backend.frame_capture import select_windows_camera
from backend.physical_pilot import LocalHeadTurn, PilotApproval, PilotCamera, PilotMeasurements
from backend.recognition_pipeline import pilot_recognition
from biometric_management_smoke import change, rows, subject_provider
from facial_enrollment_smoke import confirm, start_enrollment
from recognition_pipeline_smoke import enroll_camera
from user_management_api_smoke import api_fixture


def approval_from_file(path):
    repository = Path(__file__).resolve().parents[2]
    path = Path(path).resolve(strict=True)
    if path.is_relative_to(repository) or path.stat().st_size > 16384:
        raise ValueError("Use a small private approval file outside the checkout")
    approval = PilotApproval.model_validate_json(path.read_bytes())
    approval.check()
    return approval


def run(port, admin, approval_path):
    approval = approval_from_file(approval_path)
    selected = select_windows_camera(approval.selection)
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Pilot requires an attended local console")
    require(input("Confirm the approval records and current scene. Type START APPROVED PILOT: ") == "START APPROVED PILOT",
            "Pilot start was declined")
    models = Path(os.environ["FACEACCESS_VISION_MODELS"])
    SERVICE_LOGINS["recognition_reader"] = "fa_step43_recognition_reader"
    with api_fixture(port, admin, facilities=True, devices=True, biometrics=True, login=False) as f:
        provide_test_operator(f)
        camera = enroll_camera(f)
        people = {entry.alias: entry for entry in approval.participants}
        users = {alias: change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Pilot",
                               last_name="Participant", username=alias)["user_id"] for alias in people}
        accounts = {alias: (f.org, users[alias], entry.password_hash) for alias,entry in people.items()}
        _, consent_control, _, _ = subject_provider(f, port,
            {alias: (user, password) for alias, (_, user, password) in accounts.items()}, hashed=True)
        enrollment_source = partial(PilotCamera, selected, approval.expires_at)
        enrollment_control, enroll, _, _ = start_enrollment(f, port, accounts, f.biometric_key, None,
                                                             source_factory=enrollment_source)
        options = worker_options(port, "recognition_reader", "physical_pilot")
        passfile = os.environ.pop("PGPASSFILE")
        try:
            pipeline = f.stack.enter_context(pilot_recognition(models, partial(LocalHeadTurn, selected, approval.expires_at),
                db_options=options, keys={(f.org, "isolated-capture"): f.biometric_key}))
        finally:
            os.environ["PGPASSFILE"] = passfile
        measurement = PilotMeasurements()
        enrolled = {}
        consents = {}

        def apply_consent(user, session, action, consent=None):
            policy = "isolated-v1" if action == "grant" else None
            receipt = confirm(consent_control, session, action, consent_id=consent, policy_version=policy)
            with connect(port, SERVICE_LOGINS["bio_consent"], "physical_pilot_consent") as conn:
                result = api(conn, "apply_biometric_consent", (f.org, user, uuid4(), UUID(receipt["evidence_id"]),
                             action, consent, policy))["apply_biometric_consent"]
            require(result is not None, "Biometric consent action denied")
            return result["consent_id"]

        while datetime.now(timezone.utc) < approval.expires_at:
            action = input("Choose enroll, probe, withdraw, report or stop: ").strip().lower()
            if action in {"stop", ""}:
                break
            if action == "report":
                print(json.dumps(measurement.report()), flush=True)
                continue
            if action not in {"enroll", "probe", "withdraw"}:
                continue
            alias = input("Participant alias: ").strip()
            entry = people.get(alias)
            if (entry is None or (action == "enroll" and (not entry.enroll or alias in enrolled))
                    or (action == "probe" and (not entry.validate_recognition or (entry.enroll and alias not in enrolled)))
                    or (action == "withdraw" and alias not in consents)):
                print("This participant is not eligible for the requested pilot activity.")
                continue
            password = getpass("Participant passphrase: ")
            provider = enrollment_control if action == "enroll" else consent_control
            session = provider.call("authenticate", account=alias, password=password)
            consent_session = (consent_control.call("authenticate", account=alias, password=password)
                               if action == "enroll" else None)
            del password
            if session is None:
                print("Independent participant verification failed.")
                continue
            if input(f"Participant, type YES to confirm {action}, or Enter to skip: ") != "YES":
                continue
            if datetime.now(timezone.utc) >= approval.expires_at:
                break
            if action == "enroll":
                require(consent_session is not None, "Independent consent verification failed")
                if alias not in consents:
                    consents[alias] = apply_consent(users[alias], consent_session["token"], "grant")
                consent = consents[alias]
                evidence = confirm(enrollment_control, session["token"], "enroll", consent_id=consent)
                print("Face the camera. The next attempt will capture one encrypted template.", flush=True)
                enroll(session["token"], {"consent_id": consent, "request_id": evidence["request_id"],
                       "evidence_id": evidence["evidence_id"]}, 201)
                enrolled[alias] = consent
                print("Encrypted enrollment recorded.")
            elif action == "withdraw":
                apply_consent(users[alias], session["token"], "withdraw", consents[alias])
                consents.pop(alias)
                enrolled.pop(alias, None)
                require(not rows(f, "SELECT 1 FROM faceaccess.face_data WHERE organization_id=%s AND user_id=%s",
                                 f.org, users[alias]), "Withdrawal did not remove the template")
                print("Withdrawal and template removal verified.")
            else:
                print("Face the camera. Follow the local prompt. Press Ctrl+C to stop the attempt.", flush=True)
                cancel = Event()
                previous = signal(SIGINT, lambda *_: cancel.set())
                started = monotonic()
                try:
                    result = pipeline.recognize(camera, cancel)
                finally:
                    signal(SIGINT, previous)
                expected = "ENROLLED" if alias in enrolled else "UNKNOWN"
                measurement.record(expected, result.outcome, result.subject == (f.org, users[alias]), (monotonic()-started)*1000)
                print(f"Pilot outcome: {result.outcome}")
                if result.outcome in {"UNAVAILABLE", "TIMED_OUT", "CANCELLED"}:
                    break
        require(not rows(f, "SELECT 1 FROM faceaccess.gate_command"), "Pilot produced a gate command")
        require(not rows(f, "SELECT 1 FROM faceaccess.access_log"), "Pilot produced an access decision")
        print(json.dumps(measurement.report()), flush=True)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--check-approval":
            approval_from_file(sys.argv[2])
            print("Pilot manifest format and expiry passed. Verify source approvals separately.", flush=True)
        else:
            run(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except (EOFError, KeyboardInterrupt):
        print("Physical pilot stopped.", flush=True)
    except Exception as error:
        print(f"Physical pilot stopped safely ({type(error).__name__}).", file=sys.stderr)
        raise SystemExit(1) from None
