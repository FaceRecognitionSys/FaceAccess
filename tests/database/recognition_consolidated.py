"""Step 59.3 acceptance and timing on disposable PostgreSQL."""

import json
import os
import secrets
import struct
import sys
import time
import traceback
import base64
import multiprocessing as mp
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from statistics import median, quantiles
from unittest.mock import patch
from uuid import UUID, uuid4

import cv2
import jwt
import numpy
import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import change_db, worker_options
from backend.activation_crypto import new_token
from backend.face_alignment import FaceAlignment, FaceOutcome
from backend.recognition_pipeline import RecognitionResult, isolated_recognition
from biometric_management_smoke import change, rows, subject_provider
from facial_enrollment_smoke import confirm
from facial_recognition_smoke import grant_consent
from recognition_pipeline_smoke import assert_stale, controlled_frame, enroll_camera, insert_template, wait_for_query
from tests.vision.synthetic_faces import challenge_frames, portrait
from user_management_api_smoke import api_fixture


def reference(models):
    aligner = FaceAlignment.from_directory(models)
    result = aligner.embed(aligner.align_frame(portrait()))
    require(result.outcome is FaceOutcome.EMBEDDED, "Synthetic reference failed")
    return result.payload


def subject(f, port, name):
    user = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                  last_name=name, username=name)
    return user, grant_consent(f, port, user["user_id"])


def timed_custody(connection, keys):
    from backend import recognition_custody as custody

    match = custody.match_templates
    matcher = custody._RecognitionCustody(keys)
    def dispatch(**job):
        scoring = 0
        def timed_match(*args):
            nonlocal scoring
            start = time.perf_counter()
            try:
                return match(*args)
            finally:
                scoring = time.perf_counter()-start
        start = time.perf_counter()
        with patch.object(custody, "match_templates", timed_match):
            result = matcher(**job)
        return result | {"score_ms": scoring*1000, "decrypt_validate_ms": (time.perf_counter()-start-scoring)*1000}
    custody.serve(connection, dispatch, request_limit=custody.RECOGNITION_REQUEST_LIMIT)


def benchmark(f, port, models, key, payload, counts):
    user, consent = subject(f, port, "recognition-benchmark")
    uid = user["user_id"]
    options = worker_options(port, "recognition_reader", "592")
    keys = {(f.org, "recognition-fixture"): key}
    print(f"ENV Python {sys.version.split()[0]} OpenCV {cv2.__version__} NumPy {numpy.__version__} psycopg {psycopg.__version__}", flush=True)
    previous = 0
    for count in counts:
        for _ in range(count-previous):
            insert_template(f, key, uid, consent, payload)
        previous = count
        camera = enroll_camera(f, lifetime=timedelta(days=1))
        with patch.dict(os.environ), patch("backend.recognition_pipeline.recognition_custody_provider", timed_custody):
            os.environ.pop("PGPASSFILE", None)
            start = time.perf_counter()
            with isolated_recognition(models, challenge_frames(), db_options=options, keys=keys) as pipeline:
                startup = (time.perf_counter()-start)*1000
                samples = defaultdict(list)
                for component, method, label in ((pipeline._reader, "call", None),
                        (pipeline._capture, "capture", "capture"), (pipeline._custody, "call", "custody")):
                    original = getattr(component, method)
                    def timed(*args, original=original, label=label, **kwargs):
                        before = time.perf_counter()
                        result = original(*args, **kwargs)
                        samples[label or args[0]].append((time.perf_counter()-before)*1000)
                        if label == "custody":
                            for field in ("score_ms", "decrypt_validate_ms"):
                                samples[field].append(result[field])
                        return result
                    setattr(component, method, timed)
                outcomes = defaultdict(int)
                warmups = defaultdict(int)
                for iteration in range(110):
                    if iteration == 10:
                        samples.clear()
                    before = time.perf_counter()
                    result = pipeline.recognize(camera)
                    elapsed = (time.perf_counter()-before)*1000
                    if iteration == 0:
                        print(f"COLD count={count} startup_ms={startup:.3f} first_ms={elapsed:.3f} outcome={result.outcome}", flush=True)
                    if iteration >= 10:
                        samples["total"].append(elapsed)
                        outcomes[result.outcome] += 1
                    else:
                        warmups[result.outcome] += 1
                summary = {stage: [round(median(values),3), round(quantiles(values,n=100,method="inclusive")[94],3)
                                   if len(values)>1 else round(values[0],3)]
                           for stage, values in samples.items()}
                print("BENCH", count, json.dumps(summary), "timed", dict(outcomes), "warmups", dict(warmups), flush=True)


def race(f, port, pipeline, camera, entered, hold, role, routine, args, expected, recognition_first):
    def mutate():
        with connect(port, SERVICE_LOGINS[role], "recognition_lifecycle_593") as conn:
            return api(conn, routine, args)[routine]

    hold.value = True
    entered.clear()
    with ThreadPoolExecutor(max_workers=2) as tasks:
        pending = tasks.submit(pipeline.recognize, camera)
        try:
            require(entered.wait(3), "Recognition did not reach the in-flight capture")
            if recognition_first:
                with f.observer.transaction():
                    f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
                    hold.value = False
                    wait_for_query(f, "revalidate_facial_recognition")
                    mutation = tasks.submit(mutate)
                    end = time.monotonic()+1
                    while True:
                        f.observer.execute("SELECT pg_stat_clear_snapshot()")
                        if rows(f, """SELECT EXISTS(SELECT FROM pg_stat_activity
                            WHERE application_name='recognition_lifecycle_593' AND wait_event='advisory') AS waiting""")[0]["waiting"]:
                            break
                        require(time.monotonic()<end, "Mutation was not queued behind recognition")
                        time.sleep(.015)
                require(mutation.result(timeout=6) is not None, "Queued mutation did not commit")
            else:
                with connect(port, SERVICE_LOGINS[role], "recognition_lifecycle_593") as leader:
                    require(api(leader, routine, args)[routine] is not None, "Mutation did not stage")
                    hold.value = False
                    wait_for_query(f, "revalidate_facial_recognition")
        finally:
            hold.value = False
        result = pending.result(timeout=6)
        require(result == (expected if recognition_first else RecognitionResult("UNAVAILABLE")),
                f"Incorrect result for {routine} with recognition first={recognition_first} ({result.outcome})")


def acceptance(f, port, models, camera, key, payload, admin, pg_bin):
    fixtures = {}
    for action in ("withdraw", "renew", "remove", "delete"):
        for first in (False, True):
            name = f"{action}-{int(first)}"
            user = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                          last_name=name, username=name)
            fixtures[action, first] = user, "Synthetic recognition " + new_token()
    identities = {user["username"]: (user["user_id"], phrase) for user, phrase in fixtures.values()}
    _, control, _, _ = subject_provider(f, port, identities)
    claims = jwt.decode(f.token, options={"verify_signature": False})
    binding = (f.org, int(claims["sid"]), f.subject.user_id, claims["exp"])
    options = worker_options(port, "recognition_reader", "592")
    spawn = mp.get_context("spawn")
    entered, hold = spawn.Event(), spawn.RawValue("b", False)
    baseline = {p.pid for p in mp.active_children()}
    keys = {(f.org, "recognition-fixture"): key}
    history = rows(f, """INSERT INTO faceaccess.access_log(organization_id,access_point_id,occurred_at,
        location_time_zone,result,authentication_method,liveness_result,request_id)
        SELECT organization_id,access_point_id,clock_timestamp(),'UTC','GRANTED','PASSWORD','NOT_APPLICABLE',%s
        FROM faceaccess.device WHERE organization_id=%s AND device_id=%s RETURNING *""", uuid4(), f.org, camera.device)
    sessions = rows(f, "SELECT count(*) AS n FROM faceaccess.auth_session")
    frames = challenge_frames(baseline=partial(controlled_frame, entered, hold))
    with isolated_recognition(models, frames, db_options=options, keys=keys) as pipeline:
        for (action, first), (user, phrase) in fixtures.items():
            uid = user["user_id"]
            token = control.call("authenticate", account=user["username"], password=phrase)["token"]
            grant = confirm(control, token, "grant", policy_version="isolated-v1")
            with connect(port, SERVICE_LOGINS["bio_consent"], "recognition_grant_593") as conn:
                consent = api(conn, "apply_biometric_consent", (f.org,uid,uuid4(),UUID(grant["evidence_id"]),
                              "grant",None,"isolated-v1"))["apply_biometric_consent"]["consent_id"]
            insert_template(f, key, uid, consent, payload)
            tid = rows(f, "SELECT face_data_id FROM faceaccess.face_data WHERE consent_id=%s AND organization_id=%s", consent, f.org)[0]["face_data_id"]
            if action in {"withdraw", "renew"}:
                policy = None if action == "withdraw" else "isolated-v1"
                proof = confirm(control, token, action, consent_id=consent, policy_version=policy)
                role, routine = "bio_consent", "apply_biometric_consent"
                args = (f.org,uid,uuid4(),UUID(proof["evidence_id"]),action,consent,policy)
            elif action == "remove":
                role, routine = "bio_admin", "admin_biometric_template"
                args = (*binding,"remove",uuid4(),uid,None,tid,1,None,None,None)
            else:
                role, routine = "user_admin", "admin_user_lifecycle"
                args = (*binding,uuid4(),"SOFT_DELETE",uid,datetime.fromisoformat(user["updated_at"]),True)
            race(f, port, pipeline, camera, entered, hold, role, routine, args, RecognitionResult("MATCH",(f.org,uid)), first)
            fresh = pipeline.recognize(camera)
            require(fresh == RecognitionResult("UNKNOWN"), f"Fresh recognition after {action} returned {fresh.outcome}")
        print("593 both committed orders passed for withdrawal, renewal, removal and deletion", flush=True)

        uid = fixtures["remove", True][0]["user_id"]
        consent = rows(f, "SELECT consent_id FROM faceaccess.biometric_consent WHERE organization_id=%s AND user_id=%s", f.org,uid)[0]["consent_id"]
        insert_template(f, key, uid, consent, payload)
        other = fixtures["remove", False][0]["user_id"]
        other_consent = rows(f, "SELECT consent_id FROM faceaccess.biometric_consent WHERE organization_id=%s AND user_id=%s", f.org,other)[0]["consent_id"]
        opposite = struct.pack("<128f", *(-v for v in struct.unpack("<128f",payload)))
        assert_stale(f, pipeline, camera, entered, hold, partial(insert_template,f,key,other,other_consent,opposite))
        require(pipeline.recognize(camera) == RecognitionResult("MATCH",(f.org,uid)), "Candidate change altered the expected winning subject")
        cutoff = rows(f, """UPDATE faceaccess.biometric_consent SET expires_at=clock_timestamp()+interval '1.5 seconds'
            WHERE organization_id=%s AND consent_id=%s RETURNING expires_at""",f.org,consent)[0]["expires_at"]
        with connect(port, admin, "recognition_expiry_593") as conn:
            conn.execute("SELECT faceaccess.set_tenant_context(%s)",(f.org,))
            conn.execute("SET LOCAL ROLE faceaccess_recognition_owner")
            for moment, valid in ((cutoff-timedelta(microseconds=1), True),(cutoff,False)):
                actual = conn.execute("SELECT EXISTS(SELECT FROM faceaccess_auth_internal.bio58_current_consent(%s,%s,%s,%s)) AS ok",
                                      (f.org,uid,consent,moment)).fetchone()["ok"]
                require(actual is valid, "Consent expiry was not half-open")
        entered.clear()
        hold.value = True
        with ThreadPoolExecutor(max_workers=1) as tasks:
            pending = tasks.submit(pipeline.recognize, camera)
            try:
                require(entered.wait(3), "Expiry fixture did not reach capture")
                with f.observer.transaction():
                    f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
                    hold.value = False
                    wait_for_query(f,"revalidate_facial_recognition")
                    require(rows(f,"SELECT clock_timestamp()<%s AS fresh",cutoff)[0]["fresh"], "Expiry passed before lock wait")
                    while rows(f,"SELECT clock_timestamp()<%s AS fresh",cutoff)[0]["fresh"]:
                        time.sleep(.01)
                    wait_for_query(f, "revalidate_facial_recognition")
            finally:
                hold.value = False
            require(pending.result(timeout=5) == RecognitionResult("UNAVAILABLE"), "Consent expired during lock wait but result escaped")
        def outage():
            require(pipeline.recognize(camera) == RecognitionResult("UNAVAILABLE"), "Database outage released a scored outcome")
        change_db(port, admin, pg_bin, f.directory, outage)
        require(pipeline.recognize(camera) == RecognitionResult("UNKNOWN"), "Fresh read after restart failed")
    require({p.pid for p in mp.active_children()} == baseline, "Recognition left a child process")
    with connect(port, admin, "recognition_history_593") as conn:
        require(conn.execute("SELECT * FROM faceaccess.access_log WHERE organization_id=%s",(f.org,)).fetchall() == history,
                "Recognition altered existing password history")
        require(conn.execute("SELECT count(*) AS n FROM faceaccess.gate_command").fetchone()["n"] == 0, "Recognition created a gate command")
        require(conn.execute("SELECT count(*) AS n FROM faceaccess.auth_session").fetchall() == sessions,
                "Recognition created an authentication session")
        audit = conn.execute("SELECT metadata FROM faceaccess.audit_log WHERE organization_id=%s", (f.org,)).fetchall()
    diagnostics = json.dumps(audit) + (f.root/"postgres.log").read_text(encoding="utf-8", errors="replace")
    require(all(marker not in diagnostics for value in (key,payload) for marker in
                (value.hex(),base64.b64encode(value).decode())), "Private biometric material appeared in diagnostics")
    print("593 unchanged winner, expiry cutoff and lock wait, database restart, cleanup, redaction and password history passed", flush=True)


def run(port, admin, pg_bin, mode):
    SERVICE_LOGINS["recognition_reader"] = "fa_step43_recognition_reader"
    models = Path(os.environ["FACEACCESS_VISION_MODELS"])
    payload = reference(models)
    with api_fixture(port, admin, facilities=True, devices=True, biometrics=mode == "acceptance") as f:
        key = AESGCM.generate_key(bit_length=256)
        if mode == "acceptance":
            acceptance(f, port, models, enroll_camera(f), key, payload, admin, pg_bin)
        else:
            benchmark(f, port, models, key, payload, (1000,) if mode == "benchmark-1000" else (1, 100, 1000))


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        print(str(error) if isinstance(error, AssertionError) else type(error).__name__, file=sys.stderr)
        sys.exit(1)
