"""Consolidated Step 62 acceptance against the disposable isolated composition."""

import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta
from unittest.mock import patch
from uuid import UUID, uuid4

import jwt
import psycopg

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import change_db
from backend.activation_crypto import new_token
from backend.recognition_pipeline import RecognitionResult, isolated_recognition
from biometric_authorization_acceptance import arguments, call, wait_for_advisory
from biometric_management_smoke import change, rows, subject_provider
from facial_enrollment_smoke import confirm
from gate_command_smoke import acknowledge, assert_binding, command_for
from permission_management_api_smoke import _UNBOUNDED
from recognition_consolidated import reference
from recognition_pipeline_smoke import insert_template
from tests.vision.synthetic_faces import challenge_frames


ACK = "acknowledge_simulated_open"
FACE = "authorize_facial_access_with_simulated_command"
PASSWORD = "authorize_terminal_access_with_simulated_command"


def race(f, port, leader, follower):
    """Return results after a proven advisory-lock wait and two commits."""
    role, routine, args = leader
    with ThreadPoolExecutor(max_workers=1) as executor:
        with connect(port, SERVICE_LOGINS[role], "gate622_leader") as conn:
            first = api(conn, routine, args)[routine]
            require(first is not None, f"Could not stage {routine}")
            pending = executor.submit(call, port, follower[0], "gate622_waiter", *follower[1:])
            wait_for_advisory(f, "gate622_waiter")
        return first, pending.result(timeout=6)


def ack_call(controller, command):
    return ("gate_simulator", ACK, (controller.organization, controller.device, bytes.fromhex(controller.fingerprint),
                                    controller.expires, command["command_id"]))


def password_call(f, terminal, proof):
    return ("access_decision", PASSWORD, (f.org, terminal.id, bytes.fromhex(terminal.fingerprint),
                datetime.fromisoformat(terminal.until), UUID(proof["attempt_id"]), UUID(proof["request_id"])))


def ack_order(f, port, controller, command, mutation, ack_first):
    ack = ack_call(controller, command)
    results = race(f, port, ack, mutation) if ack_first else race(f, port, mutation, ack)
    state = "ACKNOWLEDGED" if ack_first else "CANCELLED"
    require(results[0 if ack_first else 1] == state and results[1 if ack_first else 0] is not None,
            f"Wrong acknowledgement order for {mutation[1]}")
    stored = rows(f, "SELECT status FROM faceaccess.gate_command WHERE command_id=%s", command["command_id"])
    require(stored == [{"status": state}], "Committed state disagrees with acknowledgement order")


def acceptance(f, port, admin, pg_bin, point, zone, direct, terminal, controller, camera,
               user, consent, plan, proof, authorize, key, models, settings, wrong_point):
    SERVICE_LOGINS["bio_admin"] = "fa_step43_bio_admin"
    uid = user["user_id"]
    binding = jwt.decode(f.token, options={"verify_signature": False})
    actor = (f.org, int(binding["sid"]), f.subject.user_id, binding["exp"])
    safety = rows(f, """INSERT INTO faceaccess.gate_command(organization_id,access_point_id,device_id,command_id,
        command_type,source,requested_at,expires_at) SELECT %s,%s,%s,gen_random_uuid(),kind,'MANUAL',
        statement_timestamp(),statement_timestamp()+interval '1 minute' FROM unnest(ARRAY['CLOSE','STOP']) kind RETURNING *""",
        f.org, point, controller.device)

    def create_password():
        return assert_binding(f, authorize(proof())["decision_id"], controller, terminal.id, point, "PASSWORD")

    def create_face():
        auth = ("biometric_authorization", FACE, arguments(port, camera, uid))
        result = call(port, auth[0], "gate622_face", *auth[1:])
        require(result is not None, "Trusted synthetic face attempt failed")
        return assert_binding(f, result["decision_id"], controller, camera.device, point, "FACE")

    request = password_call(f, terminal, proof())
    granted, duplicate = race(f, port, request, request)
    require(duplicate is None, "Concurrent proof replay released another decision")
    command = assert_binding(f, granted["decision_id"], controller, terminal.id, point, "PASSWORD")
    ack = ack_call(controller, command)
    first, second = race(f, port, ack, ack)
    require(first == second == "ACKNOWLEDGED" and rows(f, """SELECT count(*) AS n FROM faceaccess.audit_log
        WHERE action='step62_simulator_ack' AND request_id=%s""", command["command_id"]) == [{"n": 1}],
        "Concurrent acknowledgement committed more than one receipt")
    require(acknowledge(port, replace(controller, organization=f.foreign.organization_id), command["command_id"]) is None,
            "Foreign tenant could read command status")
    require(acknowledge(port, replace(controller, fingerprint=camera.fingerprint), command["command_id"]) is None,
            "Substituted controller fingerprint could read command status")
    require(acknowledge(port, wrong_point, command["command_id"]) is None,
            "A verified controller at another point could read command status")
    # The SQL interface derives point from the authenticated controller and has no point override.
    require(rows(f, """SELECT count(*) AS n FROM pg_proc WHERE pronamespace='faceaccess_api'::regnamespace
        AND has_function_privilege(%s,oid,'EXECUTE') AND proname='acknowledge_simulated_open' AND pronargs=5""",
        SERVICE_LOGINS["gate_simulator"]) == [{"n":1}], "Unexpected simulator entry point")

    command = create_password()
    ack = ack_call(controller, command)
    with ThreadPoolExecutor(max_workers=1) as executor, f.observer.transaction():
        f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
        pending = executor.submit(call, port, ack[0], "gate622_waiter", *ack[1:])
        wait_for_advisory(f, "gate622_waiter")
        require(rows(f, "SELECT clock_timestamp()<%s AS valid", command["expires_at"])[0]["valid"], "Command expired before lock wait")
        f.observer.execute("SELECT pg_sleep(greatest(extract(epoch FROM %s-clock_timestamp()),0))", (command["expires_at"],))
    require(pending.result(timeout=5) == "EXPIRED", "Acknowledgement crossed the exact half-open expiry")

    for ack_first in (False, True):
        mutation = ("permission_admin", "admin_permission_change", (*actor,"suspend",uuid4(),direct["permission_id"],
                    datetime.fromisoformat(direct["updated_at"]),None,None,None,None,None,None,None))
        ack_order(f, port, controller, create_password(), mutation, ack_first)
        if not ack_first:
            direct = change(f, "access-permissions/create", 201, zone_id=zone, user_id=uid, **_UNBOUNDED)
    for ack_first in (False, True):
        term = change(f, "subscriptions/create", 201, plan_id=plan, user_id=uid)
        mutation = ("subscription_admin", "admin_subscription_change", (*actor,"revoke",uuid4(),term["user_access_plan_id"],
                    datetime.fromisoformat(term["updated_at"]),None,None,None,None,None))
        ack_order(f, port, controller, create_password(), mutation, ack_first)
    change(f, "access-permissions/create", 201, zone_id=zone, user_id=uid, **_UNBOUNDED)

    phrase = new_token()
    _, control, _, _ = subject_provider(f, port, {"gate622": (uid, phrase)})
    token = control.call("authenticate", account="gate622", password=phrase)["token"]
    payload = reference(models)
    for ack_first in (False, True):
        evidence = confirm(control, token, "renew", consent_id=consent, policy_version="isolated-v1")
        mutation = ("bio_consent", "apply_biometric_consent", (f.org,uid,uuid4(),UUID(evidence["evidence_id"]),"renew",consent,"isolated-v1"))
        ack_order(f, port, controller, create_face(), mutation, ack_first)
        consent = rows(f, "SELECT consent_id FROM faceaccess.biometric_consent WHERE organization_id=%s AND user_id=%s AND withdrawn_at IS NULL",
                       f.org, uid)[0]["consent_id"]
        insert_template(f, key, uid, consent, payload)

    with patch.dict(os.environ):
        os.environ.pop("PGPASSFILE", None)
        with isolated_recognition(models, challenge_frames(), simulated_commands=True, **settings) as pipeline:
            worker = pipeline._authorization
            original = worker.call

            def lose_committed_reply(*args, **kwargs):
                result = original(*args, **kwargs)
                require(result["result"] == "GRANTED", "Loss fixture did not commit a decision")
                lost.append(result["decision_id"])
                require(original(*args, **kwargs) is None, "Lost response allowed another command")
                worker._process.kill()
                worker._process.join()
                return None

            lost = []
            with patch.object(worker, "call", side_effect=lose_committed_reply):
                require(pipeline.recognize(camera) == RecognitionResult("UNAVAILABLE"), "Lost response was disclosed as a grant")
            require(len(lost) == 1 and pipeline.recognize(camera).outcome == "GRANTED", "Worker recovery failed")
    require(len(command_for(f, lost[0])) == 1, "Uncertain commit did not preserve exactly one command")

    command = create_face()
    removed = call(port, "bio_admin", "gate622_remove", "admin_biometric_template",
                   (*actor,"remove",uuid4(),uid,None,command["face_data_id"],command["face_template_revision"],None,None,None))
    require(removed and acknowledge(port, controller, command["command_id"]) == "CANCELLED", "Template removal left a pending command")
    insert_template(f, key, uid, consent, payload)
    command = create_face()
    revision = rows(f, "SELECT revision FROM faceaccess.device WHERE organization_id=%s AND device_id=%s", f.org, camera.device)[0]["revision"]
    change(f, "devices/retire", device_id=camera.device, expected_revision=revision)
    require(acknowledge(port, controller, command["command_id"]) == "CANCELLED", "Origin retirement left a pending command")

    committed = create_password()
    require(acknowledge(port, controller, committed["command_id"]) == "ACKNOWLEDGED", "Restart fixture acknowledgement failed")
    def outage():
        try:
            acknowledge(port, controller, committed["command_id"])
        except psycopg.OperationalError:
            return
        raise AssertionError("Offline database released a status")
    change_db(port, admin, pg_bin, f.directory, outage)
    f.observer = f.stack.enter_context(connect(port, admin, "gate622_history", autocommit=True))
    require(acknowledge(port, controller, committed["command_id"]) == "ACKNOWLEDGED", "Restart lost the committed state")
    require(create_password()["status"] == "PENDING", "Fresh authorization failed after restart")
    require(rows(f, "SELECT * FROM faceaccess.gate_command WHERE source='MANUAL' ORDER BY gate_command_id") == safety,
            "Automatic command management altered local safety history")
    print("62.2 passed: observed creation and ACK races, six lifecycle orderings, lock expiry, recovery and safety isolation", flush=True)
