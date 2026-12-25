"""Focused Step 59.2 tests with mTLS, disposable PostgreSQL and synthetic frames."""

import multiprocessing as mp
import os
import secrets
import sys
import time
import traceback
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from threading import Event
from unittest.mock import patch
from uuid import uuid4

import psycopg
import cv2
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import SERVICE_LOGINS, require
from activation_runtime_integration import worker_options
from backend.biometric_custody import template_aad
from backend.face_alignment import FaceAlignment, FaceOutcome
from backend.frame_capture import SyntheticChallengeSource
from backend.recognition_pipeline import RecognitionResult, _RecognitionWorker, _Stopped, isolated_recognition, pilot_recognition
from biometric_management_smoke import change, rows
from device_management_smoke import device_call
from facial_recognition_smoke import camera_listener, grant_consent
from terminal_password_smoke import enroll_terminal
from tests.vision.synthetic_faces import challenge_frames, portrait, turned_portrait
from user_management_api_smoke import api_fixture


def controlled_frame(entered, hold):
    entered.set()
    # The supervisor may kill a stalled child. This flag needs no acknowledgement from that child.
    while hold.value:
        time.sleep(.015)
    return portrait()


def enroll_camera(f, **certificate_options):
    certs, origin, peers = camera_listener(f, **certificate_options)
    location = change(f, "facilities/locations/create", 201, name=f"Pipeline fixture {uuid4().hex}",
                      address="Synthetic", time_zone="UTC")
    zone = change(f, "facilities/zones/create", 201, location_id=location["location_id"], name="Zone", description=None)
    point = change(f, "facilities/access-points/create", 201, zone_id=zone["zone_id"], name="Point", type="GATE")["access_point_id"]
    camera = enroll_terminal(f, certs, origin, point, "CAMERA")
    device_call(f, origin, camera.context, "test-recognition-peer", 200, {})
    return peers[0]


def insert_template(f, key, subject, consent, plaintext):
    binding = str(uuid4())
    nonce = secrets.token_bytes(12)
    aad = template_aad(f.org, subject, consent, binding, "recognition-fixture")
    envelope = nonce + AESGCM(key).encrypt(nonce, plaintext, aad)
    f.observer.execute("""INSERT INTO faceaccess.face_data(organization_id,user_id,consent_id,embedding_encrypted,
        encryption_key_ref,encryption_version,model_name,model_version,embedding_dimension,template_binding_id,updated_at)
        VALUES(%s,%s,%s,%s,'recognition-fixture',1,'SFace','2021dec',128,%s,CURRENT_TIMESTAMP)""",
                       (f.org, subject, consent, envelope, binding))


def wait_for_query(f, routine):
    end = time.monotonic()+1.6
    while True:
        f.observer.execute("SELECT pg_stat_clear_snapshot()")
        waiting = rows(f, """SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name='runtime_recognition_reader_592'
            AND wait_event='advisory' AND query LIKE %s) AS waiting""", f"%{routine}%")[0]["waiting"]
        if waiting:
            return
        require(time.monotonic()<end, "Recognition did not wait on the expected tenant lock")
        time.sleep(.015)


def assert_stale(f, pipeline, camera, entered, hold, mutate):
    entered.clear()
    hold.value = True
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(pipeline.recognize, camera)
        try:
            require(entered.wait(3), "Initial snapshot did not complete before capture")
            with f.observer.transaction():
                f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
                hold.value = False
                wait_for_query(f, "revalidate_facial_recognition")
                mutate()
        finally:
            hold.value = False
        require(pending.result(timeout=6) == RecognitionResult("UNAVAILABLE"),
                "Pipeline released a result from a stale candidate set")


def deadline_and_recovery(f, pipeline, camera, entered, hold, expected):
    entered.clear()
    hold.value = True
    capture_pid = pipeline._capture.worker._process.pid
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            start = time.monotonic()
            with f.observer.transaction():
                f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
                pending = executor.submit(pipeline.recognize, camera)
                wait_for_query(f, "snapshot_facial_recognition")
                time.sleep(.9)
            require(entered.wait(3), "Delayed reader did not reach supervised capture")
            busy = pipeline.recognize(camera)
            require(busy == RecognitionResult("BUSY") and busy.subject is None, "Concurrent attempt was queued")
            require(pending.result(timeout=6) == RecognitionResult("TIMED_OUT"), "Stalled capture released a result")
            elapsed = time.monotonic()-start
            require(4.9 <= elapsed < 5.75, "Capture did not inherit the five-second total deadline")
    finally:
        hold.value = False
    require(pipeline._capture.worker._process is None, "Timed-out capture worker was not reaped")
    require(pipeline.recognize(camera) == expected, "Capture timeout did not permit a fresh attempt")
    require(pipeline._capture.worker._process.pid != capture_pid, "Recovery reused the terminated capture worker")

    cancel = Event()
    entered.clear()
    hold.value = True
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(pipeline.recognize, camera, cancel)
        try:
            require(entered.wait(3), "Capture cancellation fixture did not enter the source")
            cancel.set()
            require(pending.result(timeout=2) == RecognitionResult("CANCELLED")
                    and pipeline._capture.worker._process is None, "Cancelled capture process was not reaped")
        finally:
            hold.value = False
    require(pipeline.recognize(camera) == expected, "Cancelled capture did not permit a fresh attempt")

    cancel = Event()
    entered.clear()
    with ThreadPoolExecutor(max_workers=1) as executor:
        with f.observer.transaction():
            f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
            pending = executor.submit(pipeline.recognize, camera, cancel)
            wait_for_query(f, "snapshot_facial_recognition")
            cancel.set()
            require(pending.result(timeout=2) == RecognitionResult("CANCELLED") and not entered.is_set(),
                    "Cancellation released a result or opened capture while database was blocked")
    require(pipeline.recognize(camera) == expected, "Cancelled reader did not restart for a fresh attempt")

    # Lose an active reader while the final transaction is waiting. The completed score must stay private.
    entered.clear()
    hold.value = True
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(pipeline.recognize, camera)
        try:
            require(entered.wait(3), "Capture did not reach the failure fixture")
            with f.observer.transaction():
                f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
                hold.value = False
                wait_for_query(f, "revalidate_facial_recognition")
                pipeline._reader._process.kill()
                require(pending.result(timeout=2) == RecognitionResult("UNAVAILABLE"), "Lost reader released a score")
        finally:
            hold.value = False
    require(pipeline.recognize(camera) == expected, "Fresh attempt after reader failure did not revalidate")


def stalled_receiver(connection, options):
    with connection:
        time.sleep(15)


def blocked_pipe_cleanup():
    worker = _RecognitionWorker(stalled_receiver, None, request_limit=2*1024*1024)
    worker.start()
    try:
        worker.wait_started(time.monotonic()+8)
        try:
            worker.call("match", time.monotonic()+.3, None, fixture="x"*(1024*1024))
        except _Stopped as error:
            require(error.args == ("TIMED_OUT",), "Blocked pipe reported the wrong stop reason")
        else:
            raise AssertionError("Blocked custody pipe did not time out")
        require(worker._process is None, "Closed custody process remained registered after timeout")
    finally:
        worker.close()


def static_turn(_direction):
    return portrait()


def reversed_turn(direction):
    return turned_portrait("LEFT" if direction == "RIGHT" else "RIGHT")


def missing_return():
    return None


def blur_baseline():
    return cv2.GaussianBlur(portrait(), (0, 0), sigmaX=3)


def multiple_faces():
    frame = portrait()
    return np.concatenate((frame, frame[:, ::-1]), axis=1)


def invalid_baseline():
    return np.zeros((16, 16, 3), dtype=np.uint8)


def premature_turn():
    return turned_portrait("RIGHT")


def discontinuous_turn(direction):
    return np.roll(turned_portrait(direction), 145, axis=1)


def challenge_denials(f, models, camera, options, key):
    fixtures = (
        (challenge_frames(turn=static_turn), "INCONCLUSIVE"),
        (challenge_frames(turn=reversed_turn), "SUSPECTED_PRESENTATION_ATTACK"),
        (challenge_frames(recenter=missing_return), "INCONCLUSIVE"),
        (challenge_frames(baseline=premature_turn), "INCONCLUSIVE"),
        (challenge_frames(turn=discontinuous_turn), "INCONCLUSIVE"),
        (challenge_frames(baseline=multiple_faces), "INCONCLUSIVE"),
        (challenge_frames(baseline=blur_baseline), "INCONCLUSIVE"),
        (challenge_frames(baseline=invalid_baseline), "INCONCLUSIVE"),
    )
    for frames, outcome in fixtures:
        with isolated_recognition(models, frames, db_options=options, keys={(f.org, "recognition-fixture"): key}) as pipeline:
            with patch.object(pipeline._custody, "call") as match:
                result = pipeline.recognize(camera)
                require(result == RecognitionResult(outcome), "Rejected challenge returned the wrong status")
                match.assert_not_called()


def run(port, admin):
    blocked_pipe_cleanup()
    SERVICE_LOGINS["recognition_reader"] = "fa_step43_recognition_reader"
    models = Path(os.environ["FACEACCESS_VISION_MODELS"])
    alignment = FaceAlignment.from_directory(models)
    reference = alignment.embed(alignment.align_frame(portrait()))
    require(reference.outcome is FaceOutcome.EMBEDDED, "Synthetic reference could not be generated")
    with api_fixture(port, admin, facilities=True, devices=True) as f:
        camera = enroll_camera(f)
        subjects = [change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                           last_name=name, username=name)["user_id"] for name in ("recognition-one", "recognition-two")]
        consents = [grant_consent(f, port, subject) for subject in subjects]
        key = AESGCM.generate_key(bit_length=256)
        options = worker_options(port, "recognition_reader", "592")
        spawn = mp.get_context("spawn")
        entered, hold = spawn.Event(), spawn.RawValue("b", False)
        sources = challenge_frames(baseline=partial(controlled_frame, entered, hold))
        bound_insert = [partial(insert_template, f, key, subject, consent, reference.payload)
                        for subject, consent in zip(subjects, consents)]
        expected = RecognitionResult("MATCH", (f.org, subjects[0]))
        with patch.dict(os.environ):
            os.environ.pop("PGPASSFILE", None)
            with pilot_recognition(models, partial(SyntheticChallengeSource, *sources), db_options=options,
                                   keys={(f.org, "recognition-fixture"): key}) as pipeline:
                with patch.object(pipeline._custody, "call") as match:
                    foreign = replace(camera, organization=f.foreign.organization_id)
                    require(pipeline.recognize(foreign) == RecognitionResult("UNAVAILABLE")
                            and not entered.is_set(), "Foreign tenant opened challenge capture")
                    match.assert_not_called()
                first = pipeline.recognize(camera)
                require(first == RecognitionResult("UNKNOWN"),
                        f"Empty set did not revalidate as UNKNOWN ({first.outcome}, capture reached={entered.is_set()})")
                assert_stale(f, pipeline, camera, entered, hold, bound_insert[0])
                require(pipeline.recognize(camera) == expected, "Real synthetic capture did not match sealed reference")
                assert_stale(f, pipeline, camera, entered, hold, bound_insert[1])
                require(pipeline.recognize(camera) == RecognitionResult("AMBIGUOUS"), "Distinct tied subjects were misclassified")

                def expire_consent():
                    f.observer.execute("""UPDATE faceaccess.biometric_consent SET expires_at=clock_timestamp()
                        WHERE organization_id=%s AND consent_id=%s""", (f.org, consents[1]))

                assert_stale(f, pipeline, camera, entered, hold, expire_consent)
                deadline_and_recovery(f, pipeline, camera, entered, hold, expected)

            with isolated_recognition(models, sources, db_options=options, keys={}) as unavailable:
                require(unavailable.recognize(camera) == RecognitionResult("UNAVAILABLE"),
                        "Custody failure released a recognition result")
            challenge_denials(f, models, camera, options, key)

        require(rows(f, "SELECT count(*) AS n FROM faceaccess.gate_command") == [{"n": 0}]
                and rows(f, "SELECT count(*) AS n FROM faceaccess.access_log") == [{"n": 0}],
                "Recognition generated entry decisions or gate commands")
    print("59.2 passed: private synthetic pipeline, all scored outcomes, observed lifecycle revalidation, "
          "single admission, total deadline, cancellation and dependency recovery", flush=True)
    print("60.2 focused challenge checks passed: invalid sequences and frames suppressed matching custody", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"59.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"59.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"59.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
