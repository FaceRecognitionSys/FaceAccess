"""Focused Step 61.1 checks with the pinned models and disposable authorities."""

import os
import struct
import sys
import traceback
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from time import monotonic
from unittest.mock import patch
from uuid import UUID, uuid4

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import worker_options
from administrator_login_acceptance import audit_failure
from backend.activation_crypto import VerificationUnavailable
from backend.biometric_authorization import authorization_binding
from backend.recognition_pipeline import RecognitionResult, isolated_recognition
from backend.recognition_reader import RecognitionReader
from biometric_management_smoke import change, rows
from permission_management_api_smoke import _UNBOUNDED
from recognition_consolidated import reference, subject
from recognition_pipeline_smoke import enroll_camera, insert_template, static_turn
from role_administration_smoke import permission_denied
from tests.vision.synthetic_faces import challenge_frames
from user_management_api_smoke import api_fixture

_ACTION = "step61_biometric_access_decision"


def receipts(f):
    return rows(f, """SELECT request_id,outcome,metadata FROM faceaccess.audit_log
        WHERE organization_id=%s AND action=%s ORDER BY audit_log_id""", f.org, _ACTION)


def assert_decision(f, result, outcome, values, camera, point, uid):
    require(result.outcome == outcome and result.subject is None and result.decision_id is not None,
            "Incorrect or unbounded private decision")
    reason = "EFFECTIVE_PERMISSION" if outcome == "GRANTED" else "NO_EFFECTIVE_PERMISSION"
    require(rows(f, """SELECT user_id,device_id,access_point_id,result,reason_code,authentication_method,liveness_result
        FROM faceaccess.access_log WHERE organization_id=%s AND request_id=%s""", f.org, result.decision_id)
        == [dict(user_id=uid, device_id=camera.device, access_point_id=point, result=outcome, reason_code=reason,
                 authentication_method="FACE", liveness_result="PASSED")], "Biometric access history was incorrect")
    require(receipts(f)[-1] == dict(request_id=UUID(result.decision_id),
        outcome="SUCCESS" if outcome == "GRANTED" else "DENIED",
        metadata=dict(camera_id=camera.device, attempt_id=str(UUID(values["id"])), reason=reason)),
        "Protected receipt did not contain the exact bounded binding")


def raw_checks(f, port, camera):
    reader = RecognitionReader(partial(connect, port, SERVICE_LOGINS["recognition_reader"], "bio61_snapshot"))
    snapshot = reader.snapshot(camera)
    template = snapshot["templates"][1]
    with connect(port, SERVICE_LOGINS["biometric_authorization"], "bio61_raw") as conn:
        now = datetime.now(timezone.utc)
        original = (
            f.org, camera.device, bytes.fromhex(camera.fingerprint), camera.expires, now+timedelta(seconds=4),
            uuid4(), snapshot["point_id"], snapshot["snapshot"], template["subject"], template["template_id"],
            template["revision"], template["consent"],
        )
        control = api(conn, "authorize_facial_access", original)["authorize_facial_access"]
        require(control is not None and control["result"] == "GRANTED", "Invalid substitution control binding")
        conn.rollback()
        for index, substitute in ((0, f.foreign.organization_id), (2, bytes(32)), (4, now-timedelta(seconds=1)),
                                  (6, original[6]+1), (7, "0"*64), (8, original[8]+1),
                                  (9, original[9]+99), (10, original[10]+1), (11, original[11]+1)):
            arguments = list(original)
            arguments[index] = substitute
            require(api(conn, "authorize_facial_access", arguments)["authorize_facial_access"] is None,
                    "Substituted or expired decision binding was accepted")
            conn.commit()

    login = SERVICE_LOGINS["biometric_authorization"]
    actual = rows(f, """SELECT proname FROM pg_proc WHERE pronamespace='faceaccess_api'::regnamespace
        AND has_function_privilege(%s,oid,'EXECUTE')""", login)
    require(actual == [{"proname": "authorize_facial_access"}], "Unexpected biometric service grant")
    for role, query in (
        ("biometric_authorization", "SELECT embedding_encrypted FROM faceaccess.face_data"),
        ("biometric_authorization", "SELECT secret_hash FROM faceaccess.user_credential"),
        ("biometric_authorization", "INSERT INTO faceaccess.access_log DEFAULT VALUES"),
        ("biometric_authorization", "SET ROLE faceaccess_biometric_authorization_owner"),
        ("recognition_reader", "SELECT faceaccess_api.authorize_facial_access(1,1,NULL,now(),now(),NULL,1,NULL,1,1,1,1)"),
        ("access_decision", "SELECT faceaccess_api.authorize_facial_access(1,1,NULL,now(),now(),NULL,1,NULL,1,1,1,1)"),
    ):
        permission_denied(port, role, query)


def decisions(f, port, pipeline, camera, key, payload, consent, uid, zone, point):
    worker = pipeline._authorization
    invoke = worker.call
    observed = []

    def observe(operation, deadline, cancel, **job):
        observed.append(job["attempt"])
        return invoke(operation, deadline, cancel, **job)

    with patch.object(worker, "call", side_effect=observe):
        denied = pipeline.recognize(camera)
        assert_decision(f, denied, "DENIED", observed[-1], camera, point, uid)
        require(pipeline.recognize(replace(camera, organization=f.foreign.organization_id))
                == RecognitionResult("UNAVAILABLE") and len(observed) == 1, "A foreign peer reached authorization")
        winner = observed[-1]
        first_template = rows(f, "SELECT min(face_data_id) AS id FROM faceaccess.face_data WHERE organization_id=%s", f.org)[0]["id"]
        require(winner["template"] != first_template and winner["consent"] == consent,
                "Handoff selected the first template instead of the highest-scoring one")
        change(f, "access-permissions/create", 201, zone_id=zone, user_id=uid, **_UNBOUNDED)
        granted = pipeline.recognize(camera)
        assert_decision(f, granted, "GRANTED", observed[-1], camera, point, uid)

        with audit_failure(f.observer, _ACTION):
            require(pipeline.recognize(camera) == RecognitionResult("UNAVAILABLE"), "An audit error released a grant")
        require(len(receipts(f)) == 2 and len(rows(f, "SELECT 1 FROM faceaccess.access_log WHERE organization_id=%s", f.org)) == 2,
                "Audit failure committed a receipt or decision")

    def broken_binding(operation, deadline, cancel, **job):
        altered = deepcopy(job)
        altered["attempt"]["revision"] += 1
        return invoke(operation, deadline, cancel, **altered)

    with patch.object(worker, "call", side_effect=broken_binding):
        require(pipeline.recognize(camera) == RecognitionResult("UNAVAILABLE"), "Altered handoff proceeded")

    def stale_snapshot(operation, deadline, cancel, **job):
        insert_template(f, key, uid, consent, payload)
        return invoke(operation, deadline, cancel, **job)

    with patch.object(worker, "call", side_effect=stale_snapshot):
        require(pipeline.recognize(camera) == RecognitionResult("UNAVAILABLE"), "Changed candidate snapshot released a decision")
    require(len(receipts(f)) == 2, "An unverified attempt wrote a receipt")

    replays = []

    def lost_reply(operation, deadline, cancel, **job):
        committed = invoke(operation, deadline, cancel, **job)
        require(committed["result"] == "GRANTED", "The uncertainty fixture did not commit")
        replays.append(invoke(operation, deadline, cancel, **job))
        # Simulate loss after the database has committed, before the orchestrator observes it.
        raise VerificationUnavailable("Synthetic response loss")

    with patch.object(worker, "call", side_effect=lost_reply):
        require(pipeline.recognize(camera) == RecognitionResult("UNAVAILABLE"), "Uncertain commit released a grant")
    require(replays == [None] and len(receipts(f)) == 3, "A replay released or recorded another decision")


def run(port, admin, pg_bin=None):
    for role in ("recognition_reader", "biometric_authorization", "access_decision"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    models = Path(os.environ["FACEACCESS_VISION_MODELS"])
    payload = reference(models)
    with api_fixture(port, admin, facilities=True, devices=True, permissions=True) as f:
        camera = enroll_camera(f)
        location = rows(f, """SELECT d.access_point_id,a.zone_id FROM faceaccess.device d
            JOIN faceaccess.access_point a USING (organization_id,access_point_id)
            WHERE d.organization_id=%s AND d.device_id=%s""", f.org, camera.device)[0]
        point, zone = location["access_point_id"], location["zone_id"]
        user, consent = subject(f, port, "biometric-access-fixture")
        uid = user["user_id"]
        key = AESGCM.generate_key(bit_length=256)
        opposite = struct.pack("<128f", *(-value for value in struct.unpack("<128f", payload)))
        insert_template(f, key, uid, consent, opposite)
        insert_template(f, key, uid, consent, payload)
        settings = dict(db_options=worker_options(port, "recognition_reader", "611"),
                        authorization_db_options=worker_options(port, "biometric_authorization", "611"),
                        keys={(f.org, "recognition-fixture"): key})
        sessions = rows(f, "SELECT count(*) AS n FROM faceaccess.auth_session")
        with patch.dict(os.environ):
            os.environ.pop("PGPASSFILE", None)
            with isolated_recognition(models, challenge_frames(), **settings) as pipeline:
                decisions(f, port, pipeline, camera, key, payload, consent, uid, zone, point)
            with isolated_recognition(models, challenge_frames(turn=static_turn), **settings) as pipeline:
                with patch.object(pipeline._authorization, "call") as authorize:
                    require(pipeline.recognize(camera) == RecognitionResult("INCONCLUSIVE"),
                            "A static face challenge reached an access decision")
                    authorize.assert_not_called()
        raw_checks(f, port, camera)
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.access_log") == [{"n": 3}]
                and rows(f, "SELECT count(*) AS n FROM faceaccess.gate_command") == [{"n": 0}]
                and rows(f, "SELECT count(*) AS n FROM faceaccess.auth_session") == sessions,
                "Biometric decisions created extra history, sessions or gate commands")
        require(rows(f, """SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS forced
            FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' AND relname<>'schema_migrations'""")
            == [{"n": 23, "forced": True}], "Existing application tables or forced RLS changed")
        if pg_bin:
            from biometric_authorization_acceptance import acceptance

            acceptance(f, port, admin, pg_bin, models, settings, camera, zone, key, payload)
    print("61.1 passed: private live match, exact ACLs, atomic grant/denial and audit, stale/expired/substituted denial, "
          "uncertain commit and replay suppression", flush=True)


if __name__ == "__main__":
    step = "61.2" if len(sys.argv) > 3 else "61.1"
    try:
        run(int(sys.argv[1]), sys.argv[2], *sys.argv[3:])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"{step} assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"{step} database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"{step} failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
