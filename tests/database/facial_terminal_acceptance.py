"""Isolated Chrome, mutual TLS and PostgreSQL facial terminal checks."""

import multiprocessing as mp
import os
from functools import partial
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import worker_options
from administrator_login_smoke import start_worker
from backend.activation_crypto import new_token
from backend.activation_runtime import PrivateClient
from backend.recognition_pipeline import isolated_recognition
from backend.terminal_web import create_terminal_web
from biometric_management_smoke import change, rows, subject_provider
from facial_enrollment_smoke import confirm
from permission_management_api_smoke import _UNBOUNDED
from recognition_consolidated import reference
from recognition_pipeline_smoke import insert_template
from terminal_password_smoke import counts, enroll_terminal, post, start_subjects, start_terminal
from tests.vision.synthetic_faces import challenge_frames, portrait, turned_portrait
from user_management_api_smoke import api_fixture, tls_server


def baseline(mode):
    while mode.value == 2:
        sleep(.03)
    return portrait()


def turn(mode, direction):
    return portrait() if mode.value == 1 else turned_portrait(direction)


def run(port, admin, *, browser, build, certificate_pin, checkpoint=78):
    for role in ("recognition_reader", "biometric_authorization", "terminal_setup", "terminal_evidence",
                 "terminal_verify", "terminal_proof", "access_decision"):
        SERVICE_LOGINS[role] = f"fa_step43_{role}"
    models = Path(os.environ["FACEACCESS_VISION_MODELS"])
    embedding = reference(models)
    key = AESGCM.generate_key(bit_length=256)
    with api_fixture(port, admin, facilities=True, devices=True, permissions=True) as f:
        site = change(f, "facilities/locations/create", 201, name="Facial terminal", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Entry", description=None)
        point = change(f, "facilities/access-points/create", 201, zone_id=zone["zone_id"], name="Entry", type="GATE")
        user = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                      last_name="Visitor", username="face-visitor")
        uid = user["user_id"]
        phrase, password = ("Synthetic terminal " + new_token() for _ in range(2))
        _, control, _, _ = subject_provider(f, port, {"visitor": (uid, phrase)})
        token = control.call("authenticate", account="visitor", password=phrase)["token"]

        def consent_change(action, consent=None):
            policy = "isolated-v1" if action == "grant" else None
            evidence = confirm(control, token, action, consent_id=consent, policy_version=policy)
            with connect(port, SERVICE_LOGINS["bio_consent"], "terminal_consent") as conn:
                return api(conn, "apply_biometric_consent", (f.org, uid, uuid4(), UUID(evidence["evidence_id"]),
                           action, consent, policy))["apply_biometric_consent"]

        consent = consent_change("grant")["consent_id"]
        insert_template(f, key, uid, consent, embedding)
        password_provider, subject_http, _, _ = start_subjects(f, port, {"visitor": (user, phrase)})
        password_token = password_provider.call("authenticate", account="visitor", password=phrase)["token"]
        binding = dict(token=password_token, action="enroll")
        view = password_provider.call("view", **binding)
        evidence = password_provider.call("confirm", **binding, challenge=view["challenge"], confirmed=True)
        subject_http("/subjects/terminal-password/enroll", {"request_id": str(uuid4()), "password": password,
                     "evidence_id": evidence["evidence_id"]}, 204, token=password_token)
        mode = mp.get_context("spawn").RawValue("b", 0)
        frames = challenge_frames(baseline=partial(baseline, mode), turn=partial(turn, mode))
        pipeline = f.stack.enter_context(isolated_recognition(models, frames,
            db_options=worker_options(port, "recognition_reader", "78"),
            authorization_db_options=worker_options(port, "biometric_authorization", "78"),
            keys={(f.org, "recognition-fixture"): key}))
        observed = []
        cancelled = Event()

        class Observed:
            def recognize(self, peer, cancel, *, attempt_id):
                start = monotonic()
                result = pipeline.recognize(peer, cancel, attempt_id=attempt_id)
                observed.append((result.outcome, (monotonic()-start)*1000))
                print(f"78 observed private outcome: {result.outcome}", flush=True)
                if result.outcome == "DENIED":
                    change(f, "access-permissions/create", 201, zone_id=zone["zone_id"], user_id=uid, **_UNBOUNDED)
                if result.outcome == "GRANTED" and (checkpoint == 78 or sum(x[0]=="GRANTED" for x in observed)==2):
                    mode.value = 1
                elif result.outcome == "INCONCLUSIVE":
                    mode.value = 2
                elif result.outcome == "CANCELLED":
                    cancelled.set()
                elif result.outcome == "TIMED_OUT":
                    mode.value = 0
                return result

        access, _ = start_worker(f.stack, port, "access_decision", f.limiter)
        certs, device_origin, *_ = start_terminal(f, port, access_decision=PrivateClient(access), facial_recognition=Observed())
        camera = enroll_terminal(f, certs, device_origin, point["access_point_id"], "CAMERA")
        terminal = enroll_terminal(f, certs, device_origin, point["access_point_id"])
        device_port = urlsplit(device_origin).port
        origin, cert = f.stack.enter_context(tls_server(partial(create_terminal_web, build=build, terminal_port=device_port,
            device_context=terminal.context, camera_context=camera.context), f.root, export_cert=True))
        state = counts(f)
        scenario = dict(terminal=origin, terminal_pin=certificate_pin(cert), access_phrase=password)
        browser(f, checkpoint, scenario=scenario)
        require(cancelled.is_set(), "Browser cancellation did not reach the capture supervisor")
        mode.value = 0
        attempt = rows(f, """SELECT metadata->>'attempt_id' AS attempt FROM faceaccess.audit_log
            WHERE organization_id=%s AND action='step61_biometric_access_decision' AND outcome='SUCCESS'""", f.org)[0]["attempt"]
        post(f, device_origin, camera.context, "/device/access/face", {"request_id": attempt}, 503)
        post(f, device_origin, terminal.context, "/device/access/face", {"request_id": str(uuid4())}, 503)
        consent_change("withdraw", consent)
        browser(f, checkpoint, scenario=scenario | {"withdrawn": True})
        revision = rows(f, "SELECT revision FROM faceaccess.device WHERE organization_id=%s AND device_id=%s", f.org, camera.id)
        change(f, "devices/retire", 200, device_id=camera.id, expected_revision=revision[0]["revision"])
        post(f, device_origin, camera.context, "/device/access/face", {"request_id": str(uuid4())}, 503)
        expected = ["DENIED","GRANTED"] + (["GRANTED"] if checkpoint==130 else []) + ["GRANTED"]
        final = counts(f)
        require(final == state | {"access_decisions": state["access_decisions"]+len(expected)}, "Unexpected access, gate or session count")
        require([row["result"] for row in rows(f, """SELECT result FROM faceaccess.access_log
            WHERE organization_id=%s ORDER BY access_log_id""", f.org)] == expected, "Unexpected decisions")
        measured = [round(ms, 1) for outcome, ms in observed if outcome in {"DENIED", "GRANTED"}]
        print(f"78 passed: protected browser, denial and grant, liveness, cancellation, timeout, replay, withdrawal, revoked camera, fallback. Pipeline decision timings ms: {measured}", flush=True)
