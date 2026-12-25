"""Focused Step 62.1 checks using synthetic subjects and an isolated simulator login."""

import os
import sys
import traceback
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from access_decision_smoke import enrollment
from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import worker_options
from administrator_login_acceptance import audit_failure
from administrator_login_smoke import observed_worker, start_worker
from backend.activation_runtime import PrivateClient
from backend.recognition_pipeline import isolated_recognition
from biometric_management_smoke import change, rows
from device_management_smoke import device_call
from facial_recognition_smoke import camera_listener, grant_consent
from permission_management_api_smoke import _UNBOUNDED
from recognition_consolidated import reference
from recognition_pipeline_smoke import insert_template
from role_administration_smoke import permission_denied
from terminal_password_smoke import counts, enroll_terminal, post, start_subjects, start_terminal
from tests.vision.synthetic_faces import challenge_frames
from user_management_api_smoke import api_fixture


def device_peer(f, certs, origin, peers, point, kind):
    device = enroll_terminal(f, certs, origin, point, kind)
    device_call(f, origin, device.context, "test-recognition-peer", 200, {})
    return peers[-1]


def acknowledge(port, peer, command):
    routine = "acknowledge_simulated_open"
    with connect(port, SERVICE_LOGINS["gate_simulator"], "gate621_simulator") as conn:
        return api(conn, routine, (peer.organization, peer.device, bytes.fromhex(peer.fingerprint), peer.expires, command))[routine]


def command_for(f, decision):
    return rows(f, """SELECT g.*,a.device_id AS origin,a.authentication_method
        FROM faceaccess.gate_command g JOIN faceaccess.access_log a USING (organization_id,access_log_id)
        WHERE a.organization_id=%s AND a.request_id=%s""", f.org, decision)


def assert_binding(f, decision, peer, origin, point, method):
    commands = command_for(f, decision)
    require(len(commands) == 1, "Verified decision did not produce exactly one linked command")
    item = commands[0]
    require((item["device_id"],item["origin"],item["access_point_id"],item["authentication_method"],
             item["command_type"],item["source"],item["status"]) ==
            (peer.device,origin,point,method,"OPEN","AUTOMATIC","PENDING"), "Command has an incorrect binding")
    require(timedelta(0)<item["expires_at"]-item["requested_at"]<=timedelta(seconds=2), "Command exceeded its two-second cap")
    return item


def expiry_projection(f):
    cases = (
        ("2026-12-25T23:59:59.800000Z", "UTC", "23:00", "00:00:00.100000", "2026-12-26T00:00:00.100000Z"),
        ("2026-03-08T06:59:59.800000Z", "America/New_York", "01:00", "02:30", "2026-03-08T07:00:00Z"),
        ("2026-11-01T05:59:59.800000Z", "America/New_York", "01:30", "02:00", "2026-11-01T06:00:00Z"),
        ("2026-12-25T15:00:59.800000Z", "UTC", "15:00", "15:01:00.000001", "2026-12-25T15:01:00.000001Z"),
    )
    for instant, zone, start, end, expected in cases:
        moment = datetime.fromisoformat(instant)
        actual = rows(f, "SELECT faceaccess_auth_internal.gate_schedule_end(%s,%s,%s,%s::time,%s::time) AS deadline",
                      moment, moment+timedelta(seconds=2), zone, start, end)[0]["deadline"]
        require(actual == datetime.fromisoformat(expected), "Schedule deadline projection differed")


def run(port, admin, pg_bin=None, *, outcomes=False):
    for role in ("terminal_setup", "terminal_evidence", "terminal_verify", "terminal_proof", "access_decision", "gate_simulator",
                 "recognition_reader", "biometric_authorization"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    with api_fixture(port, admin, facilities=True, devices=True, permissions=True, subscriptions=True) as f:
        expiry_projection(f)
        user, password, (_, identity_password, _) = enrollment(f, port)
        uid = user["user_id"]
        channel, _ = start_worker(f.stack, port, "access_decision", f.limiter,
                                  entry=partial(observed_worker, simulated_commands=True))
        certs, terminal_origin, _, _, _ = start_terminal(f, port, access_decision=PrivateClient(channel))
        site = change(f, "facilities/locations/create", 201, name="Synthetic command fixture", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=site["location_id"], name="Gate zone", description=None)["zone_id"]
        point = change(f, "facilities/access-points/create", 201, zone_id=zone, name="Point", type="GATE")["access_point_id"]
        terminal = enroll_terminal(f, certs, terminal_origin, point)
        peer_certs, peer_origin, peers = camera_listener(f)
        controller = device_peer(f, peer_certs, peer_origin, peers, point, "GATE_CONTROLLER")
        camera = device_peer(f, peer_certs, peer_origin, peers, point, "CAMERA")
        baseline = counts(f)

        if outcomes:
            from gate_outcome_acceptance import harness_simulation

            advance, model = harness_simulation(port, controller)

        def proof():
            if pg_bin:
                # An extended serial run can fill the real twelve-attempt window on one terminal.
                f.observer.execute("""SELECT pg_sleep(coalesce(extract(epoch FROM min(occurred_at)+interval '1 minute 50 milliseconds'
                    -clock_timestamp()),0)) FROM faceaccess.audit_log WHERE organization_id=%s AND target_id=%s
                    AND action='term53_attempt' AND occurred_at>clock_timestamp()-interval '1 minute' HAVING count(*)>=12""",
                    (f.org,terminal.id))
            request_id = str(uuid4())
            verified = post(f, terminal_origin, terminal.context, "/device/password/verify",
                            dict(request_id=request_id, username="access-visitor", password=password), 200)
            return dict(attempt_id=verified["attempt_id"], request_id=request_id)

        def authorize(value, status=200):
            return post(f, terminal_origin, terminal.context, "/device/access/authorize", value, status)

        denied = authorize(proof())
        require(denied["result"] == "DENIED" and not command_for(f, denied["decision_id"]), "Denial created a command")
        permission = change(f, "access-permissions/create", 201, zone_id=zone, user_id=uid, **_UNBOUNDED)
        verified = proof()
        result = authorize(verified)
        entry = assert_binding(f, result["decision_id"], controller, terminal.id, point, "PASSWORD")
        credential = rows(f, "SELECT credential_id FROM faceaccess.user_credential WHERE organization_id=%s AND user_id=%s",
                          f.org, uid)[0]["credential_id"]
        require(entry["password_credential_id"] == credential and entry["face_data_id"] is None, "Password proof binding differed")
        require(acknowledge(port, controller, entry["command_id"]) == "ACKNOWLEDGED", "Valid simulator acknowledgement failed")
        require(acknowledge(port, camera, entry["command_id"]) is None, "A camera read the controller command state")
        rollback_proof = proof()
        with audit_failure(f.observer, "step62_simulator_ack"):
            rollback_entry = assert_binding(f, authorize(rollback_proof)["decision_id"], controller, terminal.id, point, "PASSWORD")
            try:
                acknowledge(port, controller, rollback_entry["command_id"])
            except psycopg.Error:
                pass
            else:
                raise AssertionError("Injected acknowledgement audit failure did not abort")
        require(rows(f, "SELECT status FROM faceaccess.gate_command WHERE command_id=%s", rollback_entry["command_id"])
                == [{"status": "PENDING"}], "Audit failure changed the pending command")
        require(acknowledge(port, controller, entry["command_id"]) == "ACKNOWLEDGED", "Duplicate acknowledgement changed the state")
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.audit_log WHERE action='step62_simulator_ack' AND request_id=%s",
                     entry["command_id"]) == [{"n": 1}], "Duplicate or unaudited acknowledgement")
        authorize(verified, 403)
        if outcomes:
            password_command = assert_binding(f, authorize(proof())["decision_id"], controller, terminal.id, point, "PASSWORD")
            require(acknowledge(port, controller, password_command["command_id"]) == "ACKNOWLEDGED", "Password simulation acknowledgement failed")
            require(model.begin(password_command["command_id"])[0], "Password simulation could not start")
            require(model.record(advance()) == "COMPLETED", "Password simulation did not complete")

        legacy = proof()
        with connect(port, SERVICE_LOGINS["access_decision"], "gate621_legacy") as conn:
            old = api(conn, "authorize_terminal_access", (f.org, terminal.id, bytes.fromhex(terminal.fingerprint),
                datetime.fromisoformat(terminal.until), UUID(legacy["attempt_id"]), UUID(legacy["request_id"])))
        require(old["authorize_terminal_access"]["result"] == "GRANTED"
                and not command_for(f, old["authorize_terminal_access"]["decision_id"]), "Decision-only password created a command")

        retry = proof()
        before = counts(f)
        with audit_failure(f.observer, "step62_command_queued"):
            authorize(retry, 503)
        require(counts(f) == before, "Queue audit failure committed history or a command")
        entry = assert_binding(f, authorize(retry)["decision_id"], controller, terminal.id, point, "PASSWORD")
        change(f, "access-permissions/suspend", permission_id=permission["permission_id"], expected_updated_at=permission["updated_at"])
        require(acknowledge(port, controller, entry["command_id"]) == "CANCELLED", "Permission suspension did not cancel the pending command")
        require(rows(f, "SELECT password_credential_id FROM faceaccess.gate_command WHERE command_id=%s", entry["command_id"])
                == [{"password_credential_id": None}], "Terminal command retained proof")

        plan = change(f, "access-plans/create", 201, name="Synthetic command plan", description=None,
                      duration_days=None, price=None, currency_code=None)["plan_id"]
        change(f, "access-permissions/create", 201, zone_id=zone, plan_id=plan, **_UNBOUNDED)
        term = change(f, "subscriptions/create", 201, plan_id=plan, user_id=uid)
        entry = assert_binding(f, authorize(proof())["decision_id"], controller, terminal.id, point, "PASSWORD")
        suspended = change(f, "subscriptions/suspend", user_access_plan_id=term["user_access_plan_id"], expected_updated_at=term["updated_at"])
        require(acknowledge(port, controller, entry["command_id"]) == "CANCELLED", "Subscription suspension did not cancel entry")

        consent = grant_consent(f, port, uid)
        direct = change(f, "access-permissions/create", 201, zone_id=zone, user_id=uid, **_UNBOUNDED)
        key = AESGCM.generate_key(bit_length=256)
        models = Path(os.environ["FACEACCESS_VISION_MODELS"])
        insert_template(f, key, uid, consent, reference(models))
        settings = dict(db_options=worker_options(port, "recognition_reader", "621"),
                        authorization_db_options=worker_options(port, "biometric_authorization", "621"),
                        keys={(f.org,"recognition-fixture"):key})
        with patch.dict(os.environ):
            os.environ.pop("PGPASSFILE", None)
            with isolated_recognition(models, challenge_frames(), **settings) as pipeline:
                legacy_face = pipeline.recognize(camera)
            with isolated_recognition(models, challenge_frames(), simulated_commands=True, **settings) as pipeline:
                face = pipeline.recognize(camera)
                if outcomes:
                    face_command = assert_binding(f, face.decision_id, controller, camera.device, point, "FACE")
        if outcomes:
            require(acknowledge(port, controller, face_command["command_id"]) == "ACKNOWLEDGED", "Biometric simulation acknowledgement failed")
            require(model.begin(face_command["command_id"])[0], "Biometric simulation could not start")
            require(model.record(advance()) == "COMPLETED", "Biometric simulation did not complete")
        require(legacy_face.outcome == "GRANTED" and not command_for(f, legacy_face.decision_id), "Decision-only face created a command")
        require(face.outcome == "GRANTED", "Synthetic biometric authorization failed")
        entry = face_command if outcomes else assert_binding(f, face.decision_id, controller, camera.device, point, "FACE")
        require(entry["biometric_consent_id"] == consent and entry["face_template_revision"] == 1
                and entry["face_data_id"] is not None and entry["password_credential_id"] is None, "Face proof binding differed")
        if not outcomes:
            f.observer.execute("SELECT pg_sleep(greatest(extract(epoch FROM %s-clock_timestamp()),0))", (entry["expires_at"],))
            require(acknowledge(port, controller, entry["command_id"]) == "EXPIRED", "Expired face command was acknowledged")

        other_controller = device_peer(f, peer_certs, peer_origin, peers, point, "GATE_CONTROLLER")
        withheld = authorize(proof())
        require(withheld["result"] == "GRANTED" and not command_for(f, withheld["decision_id"])
                and rows(f, "SELECT outcome FROM faceaccess.audit_log WHERE action='step62_command_withheld' AND request_id=%s",
                         withheld["decision_id"]) == [{"outcome": "DENIED"}], "Ambiguous controller did not withhold the command")
        revision = rows(f, "SELECT revision FROM faceaccess.device WHERE organization_id=%s AND device_id=%s",
                        f.org, other_controller.device)[0]["revision"]
        change(f, "devices/retire", device_id=other_controller.device, expected_revision=revision)
        if pg_bin:
            from gate_command_acceptance import acceptance

            change(f, "subscriptions/revoke", user_access_plan_id=term["user_access_plan_id"], expected_updated_at=suspended["updated_at"])
            other_point = change(f, "facilities/access-points/create", 201, zone_id=zone, name="Different point",
                                 type="GATE")["access_point_id"]
            wrong_point = device_peer(f, peer_certs, peer_origin, peers, other_point, "GATE_CONTROLLER")
            acceptance(f, port, admin, pg_bin, point, zone, direct, terminal, controller, camera,
                       user, consent, plan, proof, authorize, key, models, settings, wrong_point)
        control, subject_http, _, _ = start_subjects(f, port, {"visitor-revoke": (user, identity_password)})
        token = control.call("authenticate", account="visitor-revoke", password=identity_password)["token"]
        intent = dict(token=token, action="revoke")
        challenge = control.call("view", **intent)["challenge"]
        evidence = control.call("confirm", **intent, challenge=challenge, confirmed=True)["evidence_id"]
        entry = assert_binding(f, authorize(proof())["decision_id"], controller, terminal.id, point, "PASSWORD")
        subject_http("/subjects/terminal-password/revoke", dict(request_id=str(uuid4()), evidence_id=evidence), 204, token=token)
        require(acknowledge(port, controller, entry["command_id"]) == "CANCELLED", "Credential revocation did not cancel entry")
        permission_denied(port, "gate_simulator", "UPDATE faceaccess.gate_command SET status='ACKNOWLEDGED'")
        permission_denied(port, "access_decision", "SELECT faceaccess_api.acknowledge_simulated_open(1,1,NULL,now(),NULL)")
        require(counts(f)["sessions"] == baseline["sessions"] and rows(f, "SELECT count(*) AS n FROM faceaccess.gate_event WHERE organization_id=%s", f.org) == [{"n":2 if outcomes else 0}],
                "Simulator created sessions or physical gate events")
    print("62.1 passed: atomic password and face commands, deadlines, protected simulator ACK, cancellation, replay and audit rollback", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], *([] if "--outcomes" in sys.argv else sys.argv[3:]), outcomes="--outcomes" in sys.argv)
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, psycopg.Error):
            print(f"62.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(str(error) if isinstance(error, AssertionError) else type(error).__name__, file=sys.stderr)
        sys.exit(1)
