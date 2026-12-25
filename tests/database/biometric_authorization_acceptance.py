"""Step 61.2 supplemental cases using authenticated, independently committing connections."""

import os
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import partial
from unittest.mock import patch
from uuid import UUID, uuid4

import jwt

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import change_db
from backend.activation_crypto import new_token
from backend.recognition_pipeline import RecognitionResult, isolated_recognition
from backend.recognition_reader import RecognitionReader
from biometric_authorization_smoke import receipts
from biometric_management_smoke import change, rows, subject_provider
from facial_enrollment_smoke import confirm
from permission_management_api_smoke import _UNBOUNDED
from recognition_consolidated import subject
from recognition_pipeline_smoke import enroll_camera, insert_template
from tests.vision.synthetic_faces import challenge_frames


ROUTINE = "authorize_facial_access"


def wait_for_advisory(f, label):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        f.observer.execute("SELECT pg_stat_clear_snapshot()")
        if rows(f, """SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name=%s
            AND wait_event_type='Lock' AND wait_event='advisory') AS waiting""", label)[0]["waiting"]:
            return
        time.sleep(.01)
    raise AssertionError(f"Transaction never waited on tenant advisory lock: {label}")


def arguments(port, camera, uid, *, lifetime=4):
    reader = RecognitionReader(partial(connect, port, SERVICE_LOGINS["recognition_reader"], "bio612_snapshot"))
    snapshot = reader.snapshot(camera)
    winner = next(row for row in snapshot["templates"] if row["subject"] == uid)
    return (camera.organization, camera.device, bytes.fromhex(camera.fingerprint), camera.expires,
            datetime.now(camera.expires.tzinfo) + timedelta(seconds=lifetime), uuid4(),
            snapshot["point_id"], snapshot["snapshot"], uid, winner["template_id"], winner["revision"], winner["consent"])


def call(port, role, label, routine, args):
    with connect(port, SERVICE_LOGINS[role], label) as conn:
        return api(conn, routine, args)[routine]


def authorize(conn, args):
    return api(conn, ROUTINE, args)[ROUTINE]


def commit_order(f, port, args, mutation, authorization_first):
    role, routine, values = mutation
    with ThreadPoolExecutor(max_workers=1) as executor:
        leader = "biometric_authorization" if authorization_first else role
        with connect(port, SERVICE_LOGINS[leader], "bio612_leader") as conn:
            if authorization_first:
                granted = authorize(conn, args)
                require(granted is not None and granted["result"] == "GRANTED", f"Grant failed before {routine}")
                pending = executor.submit(call, port, role, "bio612_waiter", routine, values)
            else:
                require(api(conn, routine, values)[routine] is not None, f"Could not stage {routine}")
                pending = executor.submit(call, port, "biometric_authorization", "bio612_waiter", ROUTINE, args)
            wait_for_advisory(f, "bio612_waiter")
        result = pending.result(timeout=6)
    if authorization_first:
        require(result is not None, f"Queued mutation failed: {routine}")
    elif routine == "admin_permission_change":
        require(result is not None and result["result"] == "DENIED", "Revocation did not produce a current denial")
    else:
        require(result is None, f"Stale candidate authorized after {routine}")
    count = sum(row["metadata"]["attempt_id"] == str(args[5]) for row in receipts(f))
    require(count == int(authorization_first or routine == "admin_permission_change"), "Unexpected committed receipt count")


def races(f, port, camera, zone, key, payload):
    SERVICE_LOGINS["bio_admin"] = "fa_step43_bio_admin"
    claims = jwt.decode(f.token, options={"verify_signature": False})
    binding = (f.org, int(claims["sid"]), f.subject.user_id, claims["exp"])
    fixtures = {}
    for action in ("permission", "withdraw", "renew", "remove", "delete"):
        for first in (False, True):
            name = f"bio612-{action}-{int(first)}"
            user = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                          last_name=name, username=name)
            fixtures[action, first] = user, new_token()
    _, control, _, _ = subject_provider(f, port, {u["username"]: (u["user_id"], phrase) for u, phrase in fixtures.values()})
    for (action, first), (user, phrase) in fixtures.items():
        uid = user["user_id"]
        token = control.call("authenticate", account=user["username"], password=phrase)["token"]
        proof = confirm(control, token, "grant", policy_version="isolated-v1")
        consent = call(port, "bio_consent", "bio612_grant", "apply_biometric_consent",
                       (f.org, uid, uuid4(), UUID(proof["evidence_id"]), "grant", None, "isolated-v1"))["consent_id"]
        insert_template(f, key, uid, consent, payload)
        permission = change(f, "access-permissions/create", 201, zone_id=zone, user_id=uid, **_UNBOUNDED)
        if action in {"withdraw", "renew"}:
            policy = "isolated-v1" if action == "renew" else None
            evidence = confirm(control, token, action, consent_id=consent, policy_version=policy)
            mutation = ("bio_consent", "apply_biometric_consent",
                        (f.org, uid, uuid4(), UUID(evidence["evidence_id"]), action, consent, policy))
        elif action == "remove":
            template = rows(f, "SELECT face_data_id FROM faceaccess.face_data WHERE organization_id=%s AND consent_id=%s",
                            f.org, consent)[0]["face_data_id"]
            mutation = ("bio_admin", "admin_biometric_template", (*binding,"remove",uuid4(),uid,None,template,1,None,None,None))
        elif action == "delete":
            mutation = ("user_admin", "admin_user_lifecycle",
                        (*binding,uuid4(),"SOFT_DELETE",uid,datetime.fromisoformat(user["updated_at"]),True))
        else:
            mutation = ("permission_admin", "admin_permission_change",
                        (*binding,"suspend",uuid4(),permission["permission_id"],datetime.fromisoformat(permission["updated_at"]),
                         None,None,None,None,None,None,None))
        commit_order(f, port, arguments(port, camera, uid), mutation, first)
    print("61.2 passed ten observed committed lifecycle orderings", flush=True)


def expect_expiry_during_wait(f, port, args, cutoff):
    with ThreadPoolExecutor(max_workers=1) as executor, f.observer.transaction():
        f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
        pending = executor.submit(call, port, "biometric_authorization", "bio612_expiry_waiter", ROUTINE, args)
        wait_for_advisory(f, "bio612_expiry_waiter")
        require(rows(f, "SELECT clock_timestamp()<%s AS fresh", cutoff)[0]["fresh"], "Expiry preceded the lock wait")
        while rows(f, "SELECT clock_timestamp()<%s AS fresh", cutoff)[0]["fresh"]:
            time.sleep(.01)
    require(pending.result(timeout=5) is None, "Expired biometric authorization returned a decision")


def replay_and_expiry(f, port, admin, camera, uid):
    role = "biometric_authorization"
    args = arguments(port, camera, uid)
    before = len(receipts(f))
    with ThreadPoolExecutor(max_workers=1) as executor:
        with connect(port, SERVICE_LOGINS[role], "bio612_replay_leader") as conn:
            winner = authorize(conn, args)
            require(winner and winner["result"] == "GRANTED", "Replay race did not stage a grant")
            pending = executor.submit(call, port, role, "bio612_replay_waiter", ROUTINE, args)
            wait_for_advisory(f, "bio612_replay_waiter")
        require(pending.result(timeout=5) is None and len(receipts(f)) == before + 1, "Simultaneous replay committed twice")

    args = arguments(port, camera, uid, lifetime=1.5)
    expect_expiry_during_wait(f, port, args, args[4])
    with connect(port, SERVICE_LOGINS[role], "bio612_expiry_boundary") as conn:
        exact = conn.execute("""SELECT faceaccess_api.authorize_facial_access(%s,%s,%s,%s,clock_timestamp(),
            %s,%s,%s,%s,%s,%s,%s) AS result""", (*args[:4], uuid4(), *args[6:])).fetchone()
        require(exact["result"] is None, "An attempt starting at expiry was accepted")
    consent = args[-1]
    stored = rows(f, "SELECT expires_at FROM faceaccess.biometric_consent WHERE organization_id=%s AND consent_id=%s",
                  f.org, consent)[0]["expires_at"]
    cutoff = rows(f, """UPDATE faceaccess.biometric_consent SET expires_at=clock_timestamp()+interval '2 seconds'
        WHERE organization_id=%s AND consent_id=%s RETURNING expires_at""", f.org, consent)[0]["expires_at"]
    try:
        with connect(port, admin, "bio612_consent_boundary") as conn:
            conn.execute("SELECT faceaccess.set_tenant_context(%s)", (f.org,))
            conn.execute("SET LOCAL ROLE faceaccess_recognition_owner")
            for timestamp, expected in ((cutoff-timedelta(microseconds=1), True), (cutoff, False)):
                record = conn.execute("""SELECT EXISTS(SELECT FROM faceaccess_auth_internal.bio58_current_consent(
                    %s,%s,%s,%s)) AS valid""", (f.org, uid, consent, timestamp)).fetchone()
                require(record["valid"] is expected, "Consent must expire at equality")
        expect_expiry_during_wait(f, port, arguments(port, camera, uid), cutoff)
    finally:
        f.observer.execute("UPDATE faceaccess.biometric_consent SET expires_at=%s WHERE organization_id=%s AND consent_id=%s",
                           (stored, f.org, consent))
    require(len(receipts(f)) == before + 1, "Expiry produced a protected receipt")


def acceptance(f, port, admin, pg_bin, models, settings, camera, zone, key, payload):
    source = rows(f, "SELECT user_id FROM faceaccess.access_log WHERE organization_id=%s AND result='GRANTED' LIMIT 1", f.org)
    uid = source[0]["user_id"]
    second_camera = enroll_camera(f)
    args = arguments(port, camera, uid)
    substituted = (*args[:1], second_camera.device, bytes.fromhex(second_camera.fingerprint), second_camera.expires, *args[4:])
    require(call(port, "biometric_authorization", "bio612_camera", ROUTINE, substituted) is None,
            "Another enrolled camera used the snapshot")
    replay_and_expiry(f, port, admin, camera, uid)

    history = rows(f, """INSERT INTO faceaccess.access_log(organization_id,access_point_id,occurred_at,
        location_time_zone,result,authentication_method,liveness_result,request_id)
        VALUES(%s,%s,clock_timestamp(),'UTC','GRANTED','PASSWORD','NOT_APPLICABLE',%s) RETURNING *""", f.org, args[6], uuid4())[0]
    point = args[6]
    sessions = rows(f, "SELECT count(*) AS n FROM faceaccess.auth_session")
    other, consent = subject(f, port, "bio612-nonwinning")
    opposite = struct.pack("<128f", *(-value for value in struct.unpack("<128f", payload)))
    with patch.dict(os.environ):
        os.environ.pop("PGPASSFILE", None)
        with isolated_recognition(models, challenge_frames(), **settings) as pipeline:
            worker = pipeline._authorization
            original = worker.call

            def changed(operation, deadline, cancel, **job):
                require(job["attempt"]["subject"] == uid, "Unexpected winning subject before addition")
                insert_template(f, key, other["user_id"], consent, opposite)
                return original(operation, deadline, cancel, **job)

            with patch.object(worker, "call", side_effect=changed):
                require(pipeline.recognize(camera) == RecognitionResult("UNAVAILABLE"), "An unchanged winner bypassed snapshot validation")

            def crashed(operation, deadline, cancel, **job):
                worker._process.kill()
                worker._process.join()
                return None

            with patch.object(worker, "call", side_effect=crashed):
                require(pipeline.recognize(camera) == RecognitionResult("UNAVAILABLE"), "Dead worker released a grant")
            require(pipeline.recognize(camera).outcome == "GRANTED", "Fresh attempt did not replace dead worker")

    races(f, port, camera, zone, key, payload)
    # Stop PostgreSQL at the authorization handoff so an outage cannot be mistaken for a capture failure.
    with isolated_recognition(models, challenge_frames(), **settings) as pipeline:
        worker = pipeline._authorization
        original = worker.call

        def outage(operation, deadline, cancel, **job):
            # The guard in change_db confines the stop and restart to the disposable cluster.
            return change_db(port, admin, pg_bin, f.directory,
                             lambda: original(operation, deadline, cancel, **job))

        # Other fixtures can leave ambiguous templates. The original winner stays the only eligible subject here.
        rows(f, """UPDATE faceaccess.biometric_consent SET expires_at=clock_timestamp()
            WHERE organization_id=%s AND user_id<>%s AND withdrawn_at IS NULL
            AND (expires_at IS NULL OR expires_at>clock_timestamp()) RETURNING consent_id""", f.org, uid)
        with patch.object(worker, "call", side_effect=outage) as intercepted:
            require(pipeline.recognize(camera) == RecognitionResult("UNAVAILABLE"), "Database outage released a decision")
            intercepted.assert_called_once()
        require(pipeline.recognize(camera).outcome == "GRANTED", "Fresh authorization did not recover after restart")

    with connect(port, admin, "bio612_final") as conn:
        stored = conn.execute("SELECT * FROM faceaccess.access_log WHERE organization_id=%s AND request_id=%s",
                              (f.org, history["request_id"])).fetchone()
        require(stored == history and stored["access_point_id"] == point, "Password history was altered")
        require(conn.execute("SELECT count(*) AS n FROM faceaccess.gate_command").fetchone()["n"] == 0
                and conn.execute("SELECT count(*) AS n FROM faceaccess.auth_session").fetchall() == sessions,
                "Authorization created a gate command or dashboard session")
    print("61.2 passed observed replay and expiry waits, unchanged winner, worker and database recovery, password history", flush=True)
