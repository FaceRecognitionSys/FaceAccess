"""End-to-end access-control checks on disposable PostgreSQL and local mutual TLS."""

import os
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from access_decision_smoke import assert_decision, enrollment
from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import worker_options
from administrator_login_acceptance import audit_failure
from administrator_login_smoke import observed_worker, start_worker
from administrator_web_acceptance import FRONTEND, browser, certificate_pin
from backend.activation_crypto import VerificationUnavailable, new_token
from backend.activation_runtime import PrivateClient
from backend.device_tls import DevicePeer
from backend.recognition_pipeline import RecognitionResult, isolated_recognition
from backend.terminal_web import create_terminal_web
from biometric_authorization_acceptance import ROUTINE, arguments, call, wait_for_advisory
from biometric_management_smoke import change, rows, subject_provider
from facial_enrollment_smoke import confirm
from facial_recognition_smoke import camera_listener
from gate_command_smoke import acknowledge, assert_binding, device_peer
from gate_history_acceptance import COMMANDS, EVENTS, read, window
from gate_outcome_acceptance import harness_simulation
from permission_management_api_smoke import _UNBOUNDED
from recognition_consolidated import reference
from recognition_pipeline_smoke import insert_template
from subscription_management_api_acceptance import wait_for_clock
from terminal_password_smoke import counts, enroll_terminal, post, start_subjects, start_terminal
from tests.vision.synthetic_faces import challenge_frames
from user_management_api_smoke import api_fixture, tls_server


@contextmanager
def fixture(port, admin, *, gate_history=False, history=False, simulated_commands=False, time_zone="UTC", before_workers=None):
    for role in ("recognition_reader", "biometric_authorization", "access_decision",
                 "terminal_setup", "terminal_evidence", "terminal_verify", "terminal_proof"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    models = Path(os.environ["FACEACCESS_VISION_MODELS"])
    key = AESGCM.generate_key(bit_length=256)
    with api_fixture(port, admin, facilities=True, devices=True, permissions=True, subscriptions=True,
                     gate_history=gate_history, history=history, before_workers=before_workers,
                     operator=before_workers is not None, second_login=before_workers is not None,
                     manual_gate=before_workers is not None) as f:
        user, password, (_, identity_password, _) = enrollment(f, port)
        uid = user["user_id"]
        site = change(f, "facilities/locations/create", 201, name="Synthetic acceptance",
                      address="Synthetic", time_zone=time_zone)["location_id"]
        zone = change(f, "facilities/zones/create", 201, location_id=site, name="Entry", description=None)["zone_id"]
        point = change(f, "facilities/access-points/create", 201, zone_id=zone, name="Entry", type="GATE")["access_point_id"]
        phrase = "Synthetic fixture " + new_token()
        _, subject, _, _ = subject_provider(f, port, {"visitor": (uid, phrase)})
        token = subject.call("authenticate", account="visitor", password=phrase)["token"]

        def consent_change(action, consent=None):
            policy = "isolated-v1" if action == "grant" else None
            evidence = confirm(subject, token, action, consent_id=consent, policy_version=policy)
            if before_workers is not None:
                from backend.initial_admin_activation import ActivationDatabase
                worker = ActivationDatabase(partial(connect,port,"fa_step43_bio_consent","lifecycle_consent"),
                                            "bio_consent",scalar=True)
                return worker.call("apply_biometric_consent",f.org,uid,uuid4(),UUID(evidence["evidence_id"]),
                                   action,consent,policy)
            return call(port, "bio_consent", "access_accept_consent", "apply_biometric_consent",
                        (f.org, uid, uuid4(), UUID(evidence["evidence_id"]), action, consent, policy))

        consent = consent_change("grant")["consent_id"]
        insert_template(f, key, uid, consent, reference(models))
        recognition_options = dict(
            db_options=worker_options(port, "recognition_reader", "access_accept"),
            authorization_db_options=worker_options(port, "biometric_authorization", "access_accept"),
            keys={(f.org, "recognition-fixture"): key})
        pipeline = f.stack.enter_context(isolated_recognition(
            models, challenge_frames(), simulated_commands=simulated_commands, **recognition_options))
        worker, _ = start_worker(f.stack, port, "access_decision", f.limiter,
                                 entry=partial(observed_worker, simulated_commands=simulated_commands))
        decision = PrivateClient(worker)
        certs, origin, *_ = start_terminal(f, port, access_decision=decision, facial_recognition=pipeline)
        yield SimpleNamespace(f=f, uid=uid, user=user, identity_password=identity_password,
                              zone=zone, site=site, point=point, certs=certs, origin=origin,
                              password=password, consent=consent, consent_change=consent_change, pipeline=pipeline,
                              decision=decision, models=models, recognition_options=recognition_options,
                              terminal=enroll_terminal(f, certs, origin, point),
                              camera=enroll_terminal(f, certs, origin, point, "CAMERA"))


def proof(s, terminal=None):
    terminal = terminal or s.terminal
    request = str(uuid4())
    verified = post(s.f, s.origin, terminal.context, "/device/password/verify",
                    dict(request_id=request, username="access-visitor", password=s.password), 200)
    return dict(attempt_id=verified["attempt_id"], request_id=request)


def authorize(s, value, status=200, *, context=None):
    return post(s.f, s.origin, context or s.terminal.context, "/device/access/authorize", value, status)


def face(s, attempt, status=200, *, context=None):
    return post(s.f, s.origin, context or s.camera.context, "/device/access/face",
                {"request_id": str(attempt)}, status)


def password_result(s, expected, *, terminal=None, time_zone="UTC"):
    terminal = terminal or s.terminal
    value = proof(s, terminal)
    response = authorize(s, value, context=terminal.context)
    assert_decision(s.f, response, value, s.uid, terminal.id, terminal.point, expected, zone=time_zone)
    return value


def face_result(s, expected, *, camera=None, time_zone="UTC", attempt=None, submit=True):
    camera = camera or s.camera
    attempt = attempt or uuid4()
    if submit:
        require(face(s, attempt, context=camera.context) == {"result": expected},
                "Facial response differed or exposed private fields")
    result = rows(s.f, """SELECT a.user_id,a.device_id,a.access_point_id,a.result,a.authentication_method,
        a.liveness_result,a.location_time_zone,a.reason_code,b.outcome,b.metadata FROM faceaccess.access_log a
        JOIN faceaccess.audit_log b USING (organization_id,request_id) WHERE a.organization_id=%s
        AND b.action='step61_biometric_access_decision' AND b.metadata->>'attempt_id'=%s""", s.f.org, str(attempt))
    reason = "EFFECTIVE_PERMISSION" if expected == "GRANTED" else "NO_EFFECTIVE_PERMISSION"
    require(result == [dict(user_id=s.uid, device_id=camera.id, access_point_id=camera.point,
        result=expected, authentication_method="FACE", liveness_result="PASSED", location_time_zone=time_zone, reason_code=reason,
        outcome="SUCCESS" if expected == "GRANTED" else "DENIED",
        metadata=dict(camera_id=camera.id, attempt_id=str(attempt), reason=reason))],
        "Facial decision or protected audit lost verified provenance")
    return attempt


def direct(s, **limits):
    return change(s.f, "access-permissions/create", 201, zone_id=s.zone, user_id=s.uid, **(_UNBOUNDED | limits))


def identity(s, port):
    direct(s)
    initial = counts(s.f)
    password_attempt = password_result(s, "GRANTED")
    face_attempt = face_result(s, "GRANTED")
    authorize(s, password_attempt, 403)
    face(s, face_attempt, 503)
    other = enroll_terminal(s.f, s.certs, s.origin, s.point)
    point = change(s.f, "facilities/access-points/create", 201, zone_id=s.zone, name="Other", type="GATE")["access_point_id"]
    other_point = enroll_terminal(s.f, s.certs, s.origin, point)
    for peer in (other, other_point):
        authorize(s, proof(s), 403, context=peer.context)
    foreign, _ = s.certs.client(s.f.foreign.organization_id, s.terminal.id)
    authorize(s, proof(s), 403, context=foreign)
    face(s, uuid4(), 503, context=foreign)
    face(s, uuid4(), 503, context=other.context)
    proof_value = proof(s)
    cutoff = rows(s.f, """UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,'{expires_at}',
        to_jsonb(clock_timestamp()+interval '1 second')) WHERE organization_id=%s AND request_id=%s
        AND action='term53_result' RETURNING (metadata->>'expires_at')::timestamptz AS cutoff""",
        s.f.org, proof_value["attempt_id"])[0]["cutoff"]
    wait_for_clock(s.f.observer, cutoff)
    authorize(s, proof_value, 403)
    peer = DevicePeer(s.f.org, s.camera.id, s.camera.fingerprint,
                      datetime.now(timezone.utc) - timedelta(minutes=1), datetime.fromisoformat(s.camera.until))
    for overrides in ({0: s.f.foreign.organization_id}, {1: other.id}, {6: point}, {4: peer.expires.replace(year=2000)}):
        args = list(arguments(port, peer, s.uid))
        for index, value in overrides.items():
            args[index] = value
        require(call(port, "biometric_authorization", "access_accept_identity", ROUTINE, args) is None,
                "Substituted or stale facial handoff was accepted")
    s.consent_change("withdraw", s.consent)
    face(s, uuid4(), 403)
    password_result(s, "GRANTED")
    retired_proof = proof(s)
    for device in (s.terminal, s.camera):
        revision = rows(s.f, "SELECT revision FROM faceaccess.device WHERE organization_id=%s AND device_id=%s",
                        s.f.org, device.id)[0]["revision"]
        change(s.f, "devices/retire", device_id=device.id, expected_revision=revision)
    authorize(s, retired_proof, 403)
    face(s, uuid4(), 503)
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 3},
            "Rejected or duplicate identity created a decision, command or session")
    print("90 passed: 3 verified decisions, identity substitutions, expiry, withdrawal, fallback and replay", flush=True)


def plan_permission(s):
    plan = change(s.f, "access-plans/create", 201, name="Synthetic access plan", description=None,
                  duration_days=None, price=None, currency_code=None)["plan_id"]
    grant = change(s.f, "access-permissions/create", 201, zone_id=s.zone, plan_id=plan, **_UNBOUNDED)
    return plan, grant


def pair(s, label, expected):
    password_result(s, expected)
    face_result(s, expected)
    print(f"Access fixture {label}: both methods {expected}", flush=True)


def revoke_permission(s, grant):
    change(s.f, "access-permissions/revoke", permission_id=grant["permission_id"],
           expected_updated_at=grant["updated_at"])


def verify_permissions(s, port):
    initial = counts(s.f)
    pair(s, "no grant", "DENIED")
    direct_grant = direct(s)
    pair(s, "direct only", "GRANTED")
    plan, plan_grant = plan_permission(s)
    change(s.f, "subscriptions/create", 201, user_id=s.uid, plan_id=plan)
    pair(s, "both grants", "GRANTED")
    revoke_permission(s, direct_grant)
    pair(s, "plan only after partial revocation", "GRANTED")
    revoke_permission(s, plan_grant)
    pair(s, "final grant revoked", "DENIED")

    wrong_zone = change(s.f, "facilities/zones/create", 201, location_id=s.site, name="Other",
                        description=None)["zone_id"]
    wrong = change(s.f, "access-permissions/create", 201, zone_id=wrong_zone, user_id=s.uid, **_UNBOUNDED)
    pair(s, "wrong zone only", "DENIED")
    revoke_permission(s, wrong)
    foreign = s.f.foreign
    loc = rows(s.f, """INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
        VALUES(%s,'Foreign','Synthetic','UTC',clock_timestamp()) RETURNING location_id""",
        foreign.organization_id)[0]["location_id"]
    rows(s.f, """INSERT INTO faceaccess.zone(organization_id,zone_id,location_id,name,updated_at)
        OVERRIDING SYSTEM VALUE VALUES(%s,%s,%s,'Foreign',clock_timestamp()) RETURNING zone_id""",
        foreign.organization_id, s.zone, loc)
    rows(s.f, """INSERT INTO faceaccess.permission(organization_id,user_id,zone_id,updated_at)
        VALUES(%s,%s,%s,clock_timestamp()) RETURNING permission_id""", foreign.organization_id, foreign.user_id, s.zone)
    pair(s, "foreign tenant with same zone identifier", "DENIED")

    current = direct(s)
    value = proof(s)
    claims = jwt.decode(s.f.token, options={"verify_signature": False})
    binding = (s.f.org, int(claims["sid"]), s.f.subject.user_id, claims["exp"])
    args = (*binding, "revoke", uuid4(), current["permission_id"], datetime.fromisoformat(current["updated_at"]),
            None, None, None, None, None, None, None)
    with ThreadPoolExecutor(max_workers=1) as executor:
        with connect(port, SERVICE_LOGINS["permission_admin"], "access_accept_revoke") as leader:
            revoked = api(leader, "admin_permission_change", args)["admin_permission_change"]
            require(revoked and revoked["status"] == "REVOKED", "Concurrent revocation did not stage")
            waiting = executor.submit(authorize, s, value)
            wait_for_advisory(s.f, "runtime_access_decision_441")
        response = waiting.result(timeout=8)
    assert_decision(s.f, response, value, s.uid, s.terminal.id, s.point, "DENIED", zone="UTC")
    face_result(s, "DENIED")
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 16},
            "Permission matrix produced an unexpected decision, command or session count")
    print("91 passed: 16 reconciled decisions and receipts, observed permission lock wait, zero commands", flush=True)


def verify_term_projections(s, port, admin, start, end):
    step = timedelta(microseconds=1)
    with connect(port, admin, "access_accept_term_boundary") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (s.f.org,))
        conn.execute("SET LOCAL ROLE faceaccess_access_decision_owner")
        for timestamp, allowed in ((start-step, False), (start, True), (end-step, True), (end, False)):
            row = conn.execute("SELECT faceaccess_auth_internal.permission_applies(%s,%s,%s,%s) AS allowed",
                               (s.f.org, s.uid, s.zone, timestamp)).fetchone()
            require(row["allowed"] is allowed, "Term boundary differed from the half-open interval")


def term_change(s, term, operation, status=200, **fields):
    return change(s.f, "subscriptions/" + operation, status, user_access_plan_id=term["user_access_plan_id"],
                  expected_updated_at=term["updated_at"], **fields)


def verify_simulated_commands(s, port, plan):
    SERVICE_LOGINS["gate_simulator"] = "fa_step43_gate_simulator"
    certs, origin, peers = camera_listener(s.f)
    controller = device_peer(s.f, certs, origin, peers, s.point, "GATE_CONTROLLER")
    _, model = harness_simulation(port, controller)
    for status in ("EXPIRED", "CANCELLED"):
        value = proof(s)
        cutoff = rows(s.f, "SELECT clock_timestamp()+interval '5 seconds' AS deadline")[0]["deadline"]
        term = change(s.f, "subscriptions/create", 201, user_id=s.uid, plan_id=plan,
                      end_at=cutoff.isoformat() if status == "EXPIRED" else None)
        routine = "authorize_terminal_access_with_simulated_command"
        with connect(port, SERVICE_LOGINS["access_decision"], "access_accept_command") as conn:
            if status == "EXPIRED":
                wait_for_clock(s.f.observer, cutoff - timedelta(seconds=1.8))
            response = api(conn, routine, (s.f.org, s.terminal.id, bytes.fromhex(s.terminal.fingerprint),
                           datetime.fromisoformat(s.terminal.until), UUID(value["attempt_id"]),
                           UUID(value["request_id"])))[routine]
        require(response is not None and response["result"] == "GRANTED",
                f"{status} fixture did not authorize while its term was current")
        assert_decision(s.f, response, value, s.uid, s.terminal.id, s.point, "GRANTED", zone="UTC")
        command = assert_binding(s.f, response["decision_id"], controller, s.terminal.id, s.point, "PASSWORD")
        if status == "EXPIRED":
            require(command["expires_at"] == cutoff, "Command deadline did not project the subscription end")
            wait_for_clock(s.f.observer, cutoff)
        else:
            revoked = term_change(s, term, "revoke")
            require(revoked["status"] == "REVOKED", "Term did not revoke")
            require(rows(s.f, """SELECT outcome FROM faceaccess.audit_log WHERE organization_id=%s
                AND action='admin_entitlement_term_revoke' AND target_id=%s""", s.f.org,
                term["user_access_plan_id"]) == [{"outcome": "SUCCESS"}], "Missing protected term revocation receipt")
        before_ack = rows(s.f, "SELECT status FROM faceaccess.gate_command WHERE organization_id=%s AND gate_command_id=%s",
                          s.f.org, command["gate_command_id"])[0]["status"]
        require(acknowledge(port, controller, command["command_id"]) == status, "Command terminal status differed")
        require(model.begin(command["command_id"]) == (False, ()), "Invalidated OPEN started simulated motion")
        history = rows(s.f, """SELECT status,completed_at,acknowledged_at,password_credential_id FROM faceaccess.gate_command
            WHERE organization_id=%s AND gate_command_id=%s""", s.f.org, command["gate_command_id"])[0]
        require(history["status"] == status and history["completed_at"] is not None
                and history["acknowledged_at"] is None and history["password_credential_id"] is None,
                "Terminal command lost history or retained an acknowledgement or proof")
        audit = rows(s.f, """SELECT action,outcome,metadata FROM faceaccess.audit_log WHERE organization_id=%s
            AND target_type='gate_command' AND target_id=%s AND action IN
            ('step62_command_queued','step62_simulator_ack','step64_simulation_start','step64_simulation_result')
            ORDER BY audit_log_id""", s.f.org, command["gate_command_id"])
        expected = [dict(action="step62_command_queued", outcome="SUCCESS", metadata={})]
        if before_ack == "PENDING":
            expected.append(dict(action="step62_simulator_ack", outcome="DENIED", metadata={"reason": status}))
        require(audit == expected, "Terminal command audit differed or recorded movement")
        print(f"Simulated OPEN: {before_ack} before acknowledgement, {status} afterward, no movement", flush=True)
    require(rows(s.f, "SELECT count(*) AS n FROM faceaccess.gate_event WHERE organization_id=%s",
                 s.f.org) == [{"n": 0}], "Invalidated commands produced gate events")


def verify_subscriptions(s, port, admin):
    initial = counts(s.f)
    plan, _ = plan_permission(s)
    start = rows(s.f, "SELECT clock_timestamp()+interval '6 seconds' AS start")[0]["start"]
    end = start + timedelta(seconds=6)
    term = change(s.f, "subscriptions/create", 201, user_id=s.uid, plan_id=plan,
                  start_at=start.isoformat(), end_at=end.isoformat())
    verify_term_projections(s, port, admin, start, end)
    pair(s, "future subscription", "DENIED")
    wait_for_clock(s.f.observer, start)
    pair(s, "active finite subscription", "GRANTED")
    successor_end = end + timedelta(seconds=6)
    successor = term_change(s, term, "renew", 201, end_at=successor_end.isoformat())
    require(datetime.fromisoformat(successor["start_at"]) == end, "Renewal broke contiguity")
    wait_for_clock(s.f.observer, end)
    pair(s, "contiguous renewal", "GRANTED")
    wait_for_clock(s.f.observer, successor_end)
    pair(s, "expired subscription in renewal gap", "DENIED")
    current = term_change(s, successor, "renew", 201)
    require(datetime.fromisoformat(current["start_at"]) > successor_end and current["end_at"] is None,
            "Gap renewal did not create a current indefinite term")
    pair(s, "active indefinite renewal", "GRANTED")
    suspended = term_change(s, current, "suspend")
    pair(s, "suspended subscription", "DENIED")
    term_change(s, suspended, "revoke")
    pair(s, "revoked subscription", "DENIED")
    grant = direct(s)
    pair(s, "independent direct grant after subscription revocation", "GRANTED")
    revoke_permission(s, grant)
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 16},
            "Subscription decisions created commands or sessions before enabling simulation")
    verify_simulated_commands(s, port, plan)
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 18,
                                     "commands": initial["commands"] + 2},
            "Unexpected decision, command or session count after invalidation")
    print("92 passed: four exact boundaries, 16 paired decisions, two invalidated OPENs, zero movement receipts",
          flush=True)


def enrolled_point(s, zone, name):
    point = change(s.f, "facilities/access-points/create", 201, zone_id=zone, name=name,
                   type="GATE")["access_point_id"]
    return (enroll_terminal(s.f, s.certs, s.origin, point),
            enroll_terminal(s.f, s.certs, s.origin, point, "CAMERA"))


def verify_schedules(s, port):
    initial = counts(s.f)
    now = rows(s.f, "SELECT clock_timestamp() AS instant")[0]["instant"].astimezone(timezone.utc)
    start = (now - timedelta(minutes=30)).time().isoformat()
    end = (now + timedelta(minutes=30)).time().isoformat()
    hours = dict(_UNBOUNDED, start_time=start, end_time=end)
    remote_zone = "Asia/Kathmandu"
    site = change(s.f, "facilities/locations/create", 201, name="Second clock", address="Synthetic",
                  time_zone=remote_zone)["location_id"]
    zone = change(s.f, "facilities/zones/create", 201, location_id=site, name="Scheduled", description=None)["zone_id"]
    ungranted = change(s.f, "facilities/zones/create", 201, location_id=s.site, name="Ungrantable",
                       description=None)["zone_id"]
    for granted in (s.zone, zone):
        change(s.f, "access-permissions/create", 201, zone_id=granted, user_id=s.uid, **hours)
    with connect(port, s.f.observer.info.user, "schedule_test_projection") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (s.f.org,))
        conn.execute("SET LOCAL ROLE faceaccess_access_decision_owner")
        for target, expected in ((s.zone, True), (zone, False), (ungranted, False)):
            result = conn.execute("SELECT faceaccess_auth_internal.permission_applies(%s,%s,%s,%s) AS allowed",
                                  (s.f.org, s.uid, target, now)).fetchone()
            require(result["allowed"] is expected, "Reference instant did not match the location schedule")
    for terminal, camera, time_zone, expected in (
        (s.terminal, s.camera, "UTC", "GRANTED"),
        (*enrolled_point(s, zone, "Scheduled"), remote_zone, "DENIED"),
        (*enrolled_point(s, ungranted, "Ungrantable"), "UTC", "DENIED"),
    ):
        password_result(s, expected, terminal=terminal, time_zone=time_zone)
        face_result(s, expected, camera=camera, time_zone=time_zone)

    microsecond = timedelta(microseconds=1)
    checked = 0
    for opens, closes, begin, finish in (
        ("09:00", "17:00", "2026-01-10T09:00:00Z", "2026-01-10T17:00:00Z"),
        ("22:00", "06:00", "2026-01-10T22:00:00Z", "2026-01-11T06:00:00Z"),
    ):
        opening, closing = datetime.fromisoformat(begin), datetime.fromisoformat(finish)
        for instant, expected in (
            (opening-microsecond, False), (opening, True), (opening+microsecond, True),
            (closing-microsecond, True), (closing, False), (closing+microsecond, False),
        ):
            row = rows(s.f, """SELECT faceaccess_auth_internal.permission_schedule_matches(
                %s,'UTC',%s::time,%s::time) AS allowed""", instant, opens, closes)[0]
            require(row["allowed"] is expected, "Schedule microsecond boundary differed")
            checked += 1
    overnight = rows(s.f, """SELECT faceaccess_auth_internal.permission_schedule_matches(
        '2026-01-11T00:00:00Z','UTC','22:00','06:00') AS allowed""")
    require(overnight == [{"allowed": True}], "Overnight grant failed across midnight")
    repeated = rows(s.f, """SELECT count(*) AS allowed FROM (VALUES ('2026-11-01T05:30:00Z'::timestamptz),
        ('2026-11-01T06:30:00Z'::timestamptz)) v(instant) WHERE
        faceaccess_auth_internal.permission_schedule_matches(instant,'America/New_York','01:15','01:45')""")
    require(repeated == [{"allowed": 2}], "Fall-back occurrences differed")
    skipped = rows(s.f, """SELECT timezone('America/New_York', instant)::time AS local_time,
        faceaccess_auth_internal.permission_schedule_matches(instant,'America/New_York','02:00','03:00') AS allowed
        FROM (VALUES ('2026-03-08T06:59:59.999999Z'::timestamptz), ('2026-03-08T07:00:00Z'::timestamptz)) v(instant)
        ORDER BY instant""")
    require([str(row["local_time"]) for row in skipped] == ["01:59:59.999999", "03:00:00"]
            and not any(row["allowed"] for row in skipped), "The spring-forward jump contributed permission")
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 6},
            "Step 93 created unexpected decisions, commands or sessions")
    print(f"93 passed: 6 decisions and receipts, {checked} microsecond checks, overnight and both DST transitions",
          flush=True)


def revoke_under_decision(s, port, *, biometric):
    grant = direct(s)
    claims = jwt.decode(s.f.token, options={"verify_signature": False})
    binding = (s.f.org, int(claims["sid"]), s.f.subject.user_id, claims["exp"])
    arguments = (*binding, "revoke", uuid4(), grant["permission_id"], datetime.fromisoformat(grant["updated_at"]),
                 None, None, None, None, None, None, None)
    attempt = uuid4()
    ready, submit = Event(), Event()
    authorization = s.pipeline._authorization
    original = authorization.call

    def hold_after_capture(*args, **kwargs):
        ready.set()
        require(submit.wait(3), "Permission transaction did not release the biometric handoff")
        return original(*args, **kwargs)

    with ThreadPoolExecutor(max_workers=1) as executor:
        with patch.object(authorization, "call", side_effect=hold_after_capture):
            if biometric:
                pending = executor.submit(face, s, attempt)
                require(ready.wait(4), "Facial request did not reach the authorization handoff")
                label = "runtime_biometric_authorization_access_accept"
            else:
                value = proof(s)
                label = "runtime_access_decision_441"
            with connect(port, SERVICE_LOGINS["permission_admin"], "decision_revoke_leader") as leader:
                revoked = api(leader, "admin_permission_change", arguments)["admin_permission_change"]
                require(revoked and revoked["status"] == "REVOKED", "Could not stage revocation")
                if biometric:
                    submit.set()
                else:
                    pending = executor.submit(authorize, s, value)
                wait_for_advisory(s.f, label)
            response = pending.result(timeout=8)
    if biometric:
        require(response == {"result": "DENIED"}, "Face decision did not see the committed revocation")
        face_result(s, "DENIED", attempt=attempt, submit=False)
    else:
        assert_decision(s.f, response, value, s.uid, s.terminal.id, s.point, "DENIED", zone="UTC")


def verify_decision_engine(s, port):
    initial = counts(s.f)
    pair(s, "no effective permission", "DENIED")
    revoke_under_decision(s, port, biometric=False)
    revoke_under_decision(s, port, biometric=True)
    direct(s)
    pair(s, "current subject and facility", "GRANTED")
    for biometric, action in ((False, "step54_access_decision"), (True, "step61_biometric_access_decision")):
        before = counts(s.f)
        value = proof(s) if not biometric else None
        with audit_failure(s.f.observer, action):
            if biometric:
                face(s, uuid4(), 503)
            else:
                authorize(s, value, 503)
        require(counts(s.f) == before, "Audit failure committed a decision, command or session")
        if not biometric:
            require(not rows(s.f, """SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s
                AND action='term53_consumed' AND request_id=%s""", s.f.org, value["attempt_id"]),
                "Audit failure committed password proof consumption")

    before = counts(s.f)
    value = proof(s)
    with patch.object(s.decision, "call", side_effect=VerificationUnavailable("Synthetic decision worker outage")):
        authorize(s, value, 503)
    with patch.object(s.pipeline._authorization, "call",
                      side_effect=VerificationUnavailable("Synthetic biometric worker outage")):
        face(s, uuid4(), 503)
    require(counts(s.f) == before, "Unavailable dependency committed a decision, command or session")
    pair(s, "fresh attempts after recovery", "GRANTED")

    terminal, camera = enrolled_point(s, s.zone, "Inactive point fixture")
    value = proof(s, terminal)
    point = s.f.call("facilities/access-points/get", access_point_id=terminal.point)
    change(s.f, "facilities/access-points/deactivate", access_point_id=terminal.point,
           expected_updated_at=point["updated_at"])
    authorize(s, value, 403, context=terminal.context)
    face(s, uuid4(), 503, context=camera.context)
    value = proof(s)
    user = s.f.call("users/get", user_id=s.uid)
    suspended = change(s.f, "users/suspend", user_id=s.uid, expected_updated_at=user["updated_at"])
    authorize(s, value, 403)
    face(s, uuid4(), 403)
    change(s.f, "users/reactivate", user_id=s.uid, expected_updated_at=suspended["updated_at"])
    direct(s)
    s.consent_change("withdraw", s.consent)
    face(s, uuid4(), 403)
    password_result(s, "GRANTED")
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 9},
            "Step 94 created unexpected decisions, commands or sessions")
    print("94 passed: nine decisions, both observed revocation waits, audit rollback, dependency recovery and lifecycle denial",
          flush=True)


def assert_completed_open(s, controller, command, simulation):
    audit = rows(s.f, """SELECT action,outcome,request_id,occurred_at,metadata FROM faceaccess.audit_log
        WHERE organization_id=%s AND target_type='gate_command' AND target_id=%s AND action IN
        ('step62_command_queued','step62_simulator_ack','step64_simulation_start','step64_simulation_result')
        ORDER BY audit_log_id""", s.f.org, command["gate_command_id"])
    require([item["action"] for item in audit] ==
            ["step62_command_queued", "step62_simulator_ack", "step64_simulation_start", "step64_simulation_result"]
            and all(item["outcome"] == "SUCCESS" for item in audit), "Simulator audit chain duplicated or incomplete")
    queued, acknowledged, started, finished = audit
    require(queued["occurred_at"] == command["requested_at"] and acknowledged["request_id"] == command["command_id"]
            and queued["occurred_at"] <= acknowledged["occurred_at"] <= started["occurred_at"] < command["expires_at"]
            and started["request_id"] == simulation.start and finished["request_id"] == command["command_id"]
            and finished["metadata"] == dict(event_id=str(simulation.event), start_id=str(simulation.start), result="OPENED"),
            "Simulator audit times or correlations differed")
    scope = window(queued["occurred_at"].astimezone(timezone.utc)-timedelta(seconds=1),
                   finished["occurred_at"].astimezone(timezone.utc)+timedelta(seconds=1))
    filters = dict(scope, access_point_id=s.point, device_id=controller.device)
    commands = read(s.f, COMMANDS, **filters, command_type="OPEN", status="COMPLETED")["items"]
    item, = [record for record in commands if UUID(record["command_id"]) == command["command_id"]]
    require(item["gate_command_id"] == command["gate_command_id"] and item["source"] == "AUTOMATIC"
            and item["access_point_id"] == s.point and item["device_id"] == controller.device
            and item["provenance"] == "SIMULATED"
            and datetime.fromisoformat(item["requested_at"]) == queued["occurred_at"]
            and datetime.fromisoformat(item["acknowledged_at"]) == acknowledged["occurred_at"]
            and datetime.fromisoformat(item["completed_at"]) == finished["occurred_at"],
            "Protected command history lost the authorized simulation binding")
    events = s.f.call(EVENTS, **filters, event_type="GATE_OPENED")["items"]
    linked = [event for event in events if event["gate_command_id"] == item["gate_command_id"]]
    require(len(linked) == 1 and UUID(linked[0]["event_id"]) == simulation.event
            and linked[0]["access_point_id"] == s.point and linked[0]["device_id"] == controller.device
            and linked[0]["provenance"] == "SIMULATED"
            and datetime.fromisoformat(linked[0]["occurred_at"]) == finished["occurred_at"],
            "Protected history did not contain one linked simulated event")


def verify_granted_workflow(s, port):
    SERVICE_LOGINS["gate_simulator"] = "fa_step43_gate_simulator"
    initial = counts(s.f)
    direct(s)
    pair(s, "decision-only grant", "GRANTED")
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 2},
            "Default authorization created a command or session")
    controller_certs, controller_origin, peers = camera_listener(s.f)
    controller = device_peer(s.f, controller_certs, controller_origin, peers, s.point, "GATE_CONTROLLER")
    worker, _ = start_worker(s.f.stack, port, "access_decision", s.f.limiter,
                             entry=partial(observed_worker, simulated_commands=True))
    pipeline = s.f.stack.enter_context(isolated_recognition(s.models, challenge_frames(),
        simulated_commands=True, **s.recognition_options))
    _, origin, *_ = start_terminal(s.f, port, certs=s.certs, access_decision=PrivateClient(worker),
                                   facial_recognition=pipeline)
    simulator = SimpleNamespace(**vars(s))
    simulator.origin = origin
    for method in ("PASSWORD", "FACE"):
        advance, model = harness_simulation(port, controller)
        if method == "PASSWORD":
            value = proof(simulator)
            response = authorize(simulator, value)
            decision = response["decision_id"]
            device = s.terminal
        else:
            attempt = uuid4()
            require(face(simulator, attempt) == {"result": "GRANTED"}, "Face did not authorize the simulator")
            receipt = rows(s.f, """SELECT request_id FROM faceaccess.audit_log WHERE organization_id=%s
                AND action='step61_biometric_access_decision' AND metadata->>'attempt_id'=%s""", s.f.org, str(attempt))
            require(len(receipt) == 1, "Face grant did not create exactly one protected decision receipt")
            decision = receipt[0]["request_id"]
            device = s.camera
        command = assert_binding(s.f, decision, controller, device.id, s.point, method)
        require(acknowledge(port, controller, command["command_id"]) == "ACKNOWLEDGED", "OPEN was not acknowledged")
        require(model.begin(command["command_id"]) == (True, ()), "Acknowledged OPEN failed to start")
        outcome = advance()
        require(outcome is not None and outcome.result == "OPENED" and model.record(outcome) == "COMPLETED",
                "Simulated OPEN failed to complete")
        if method == "PASSWORD":
            assert_decision(s.f, response, value, s.uid, device.id, s.point, "GRANTED", zone="UTC")
            authorize(simulator, value, 403)
        else:
            face_result(simulator, "GRANTED", attempt=attempt, submit=False)
            face(simulator, attempt, 503)
        require(acknowledge(port, controller, command["command_id"]) == "COMPLETED"
                and model.begin(command["command_id"]) == (False, ()) and model.record(outcome) == "COMPLETED",
                "Simulator replay changed terminal results")
        assert_completed_open(s, controller, command, outcome)

    value = proof(simulator)
    response = authorize(simulator, value)
    assert_decision(s.f, response, value, s.uid, s.terminal.id, s.point, "GRANTED", zone="UTC")
    command = assert_binding(s.f, response["decision_id"], controller, s.terminal.id, s.point, "PASSWORD")
    deadline = command["expires_at"]
    with connect(port, s.f.observer.info.user, "granted_workflow_deadline") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (s.f.org,))
        conn.execute("SET LOCAL ROLE faceaccess_gate_command_owner")
        for instant, expected in ((deadline-timedelta(microseconds=1), deadline), (deadline, None)):
            result = conn.execute("""SELECT faceaccess_auth_internal.gate_proof_end(
                %s,%s,%s,NULL,NULL,NULL,%s,%s) AS deadline""",
                (s.f.org, command["access_log_id"], command["password_credential_id"], instant, deadline)).fetchone()
            require(result["deadline"] == expected, "OPEN deadline equality did not fail closed")
    wait_for_clock(s.f.observer, deadline)
    require(acknowledge(port, controller, command["command_id"]) == "EXPIRED", "Expired OPEN was acknowledged")
    _, model = harness_simulation(port, controller)
    require(model.begin(command["command_id"]) == (False, ()), "Expired OPEN started")
    require(not rows(s.f, """SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s AND target_type='gate_command'
        AND target_id=%s AND action IN ('step64_simulation_start','step64_simulation_result')""",
        s.f.org, command["gate_command_id"]), "Expired OPEN produced a movement receipt")
    require(rows(s.f, "SELECT count(*) AS n FROM faceaccess.gate_event WHERE organization_id=%s",
                 s.f.org) == [{"n": 2}], "Expected exactly two simulated OPEN events")
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 5,
                                     "commands": initial["commands"] + 3}, "Unexpected decision or command count")
    print("95 passed: two end-to-end simulated OPENs, protected history, replay, exact and live expiry, decision-only parity",
          flush=True)


def terminal_browser(s, step, **scenario):
    app = partial(create_terminal_web, build=FRONTEND / "dist", terminal_port=urlsplit(s.origin).port,
                  device_context=s.terminal.context, camera_context=s.camera.context)
    with tls_server(app, s.f.root, export_cert=True) as (origin, cert):
        browser(s.f, step, scenario=dict(terminal=origin, terminal_pin=certificate_pin(cert),
                 access_phrase=s.password, **scenario))


def verify_decision_history(s, expected, since, *, time_zone="UTC"):
    actions = {"PASSWORD": ("step54_access_decision", s.terminal.id, "terminal_id", "proof_attempt"),
               "FACE": ("step61_biometric_access_decision", s.camera.id, "camera_id", "attempt_id")}
    records = rows(s.f, """SELECT access_log_id,request_id,user_id,device_id,access_point_id,occurred_at,recorded_at,
        location_time_zone,result,authentication_method FROM faceaccess.access_log
        WHERE organization_id=%s AND occurred_at >= %s ORDER BY access_log_id""", s.f.org, since)
    require([(row["authentication_method"], row["result"]) for row in records] == expected,
            "Stored decision methods or outcomes differed")
    receipts = rows(s.f, """SELECT action,request_id,target_id,outcome,occurred_at,metadata FROM faceaccess.audit_log
        WHERE organization_id=%s AND occurred_at >= %s
        AND action IN ('step54_access_decision','step61_biometric_access_decision') ORDER BY audit_log_id""", s.f.org, since)
    require(len(receipts) == len(records), "Unexpected protected decision receipt count")
    scope = window(since.astimezone(timezone.utc), datetime.now(timezone.utc)+timedelta(seconds=1))
    path = "access-history/list"
    visible = s.f.call(path, **scope, access_point_id=s.point)["items"]
    require(len(visible) == len(records), "Authorized history record count differed")
    by_id = {item["access_log_id"]: item for item in visible}
    for record, receipt in zip(records, receipts):
        method, result = record["authentication_method"], record["result"]
        action, device, device_field, attempt_field = actions[method]
        metadata = receipt["metadata"]
        reason = "EFFECTIVE_PERMISSION" if result == "GRANTED" else "NO_EFFECTIVE_PERMISSION"
        require((receipt["action"], receipt["request_id"], receipt["target_id"],
                 receipt["outcome"], receipt["occurred_at"]) ==
                (action, record["request_id"], s.point, "SUCCESS" if result == "GRANTED" else "DENIED",
                 record["occurred_at"])
                and set(metadata) == {device_field, attempt_field, "reason"}
                and metadata[device_field] == device and metadata["reason"] == reason
                and UUID(metadata[attempt_field]).version == 4, "Protected decision receipt differed")
        require(record["user_id"] == s.uid and record["device_id"] == device
                and record["access_point_id"] == s.point and record["location_time_zone"] == time_zone,
                "Decision lost subject, device or point binding")
        item = by_id[record["access_log_id"]]
        for field in ("user_id", "device_id", "access_point_id", "location_time_zone", "result", "authentication_method"):
            require(item[field] == record[field], "Protected history binding differed")
        require(datetime.fromisoformat(item["occurred_at"]) == record["occurred_at"]
                and datetime.fromisoformat(item["recorded_at"]) == record["recorded_at"]
                and record["recorded_at"] >= record["occurred_at"]
                and not ({"metadata", "request_id", "password", "embedding", "proof_attempt", "attempt_id"} & item.keys()),
                "History time or protected-field projection differed")
    s.f.call(path, 403, organization=s.f.foreign.organization_id, **scope)
    return records, by_id


def verify_denied_workflow(s, port):
    certs, origin, peers = camera_listener(s.f)
    device_peer(s.f, certs, origin, peers, s.point, "GATE_CONTROLLER")
    initial = counts(s.f)
    since = rows(s.f, "SELECT clock_timestamp() AS instant")[0]["instant"]
    password_call, face_call = s.decision.call, s.pipeline.recognize
    password_requests = face_requests = 0

    def reject_second_proof(operation, **fields):
        nonlocal password_requests
        password_requests += 1
        if password_requests == 2:
            fields["attempt_id"] = str(uuid4())
        return password_call(operation, **fields)

    def unavailable_second_face(*args, **kwargs):
        nonlocal face_requests
        face_requests += 1
        if face_requests == 2:
            return RecognitionResult("UNAVAILABLE")
        return face_call(*args, **kwargs)

    with patch.object(s.decision, "call", side_effect=reject_second_proof), patch.object(
            s.pipeline, "recognize", side_effect=unavailable_second_face):
        terminal_browser(s, 96)
    require(password_requests == face_requests == 2, "Browser requests did not reach the expected fixture boundaries")
    verify_decision_history(s, [("PASSWORD", "DENIED"), ("FACE", "DENIED")], since)
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 2},
            "Denial or unverified attempt created additional decisions, commands or sessions")
    require(rows(s.f, """SELECT (SELECT count(*) FROM faceaccess.gate_event WHERE organization_id=%s) AS events,
        (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=%s
         AND action IN ('step62_simulator_ack','step64_simulation_start')) AS movement""", s.f.org, s.f.org)
        == [{"events": 0, "movement": 0}], "Denied requests produced simulator activity")
    print("96 passed: two browser denials, rejected proof, unavailable dependency, protected history, zero movement",
          flush=True)


def command_decision(conn, s, value):
    routine = "authorize_terminal_access_with_simulated_command"
    return api(conn, routine, (s.f.org, s.terminal.id, bytes.fromhex(s.terminal.fingerprint),
               datetime.fromisoformat(s.terminal.until), UUID(value["attempt_id"]), UUID(value["request_id"])))[routine]


def verify_permission_expiration(s, port):
    SERVICE_LOGINS["gate_simulator"] = "fa_step43_gate_simulator"
    initial = counts(s.f)
    certs, origin, peers = camera_listener(s.f)
    controller = device_peer(s.f, certs, origin, peers, s.point, "GATE_CONTROLLER")
    _, model = harness_simulation(port, controller)
    start = rows(s.f, "SELECT clock_timestamp()+interval '2 seconds' AS starts")[0]["starts"]
    end = start + timedelta(seconds=8)
    grant = direct(s, start_at=start.isoformat(), end_at=end.isoformat())
    tick = timedelta(microseconds=1)
    with connect(port, s.f.observer.info.user, "permission_expiration_boundary") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (s.f.org,))
        conn.execute("SET LOCAL ROLE faceaccess_access_decision_owner")
        for instant, allowed in ((start-tick, False), (start, True), (end-tick, True), (end, False), (end+tick, False)):
            result = conn.execute("SELECT faceaccess_auth_internal.permission_applies(%s,%s,%s,%s) AS allowed",
                                  (s.f.org, s.uid, s.zone, instant)).fetchone()
            require(result["allowed"] is allowed, "Temporary permission boundary differed")
    wait_for_clock(s.f.observer, start)
    pair(s, "temporary permission current", "GRANTED")
    waiting_proof = proof(s)
    wait_for_clock(s.f.observer, end - timedelta(seconds=2))
    with ThreadPoolExecutor(max_workers=1) as executor:
        with s.f.observer.transaction():
            s.f.observer.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (s.f.org,))
            waiting = executor.submit(authorize, s, waiting_proof)
            wait_for_advisory(s.f, "runtime_access_decision_441")
            require(rows(s.f, "SELECT clock_timestamp()<%s AS current", end) == [{"current": True}],
                    "Permission expired before the observed lock wait")
            wait_for_clock(s.f.observer, end)
        assert_decision(s.f, waiting.result(timeout=8), waiting_proof, s.uid, s.terminal.id,
                        s.point, "DENIED", zone="UTC")
    pair(s, "temporary permission expired", "DENIED")
    stored = s.f.call("access-permissions/get", permission_id=grant["permission_id"])
    require(stored["period_state"] == "EXPIRED" and stored["status"] == "ACTIVE"
            and stored["updated_at"] == grant["updated_at"],
            "Natural expiry rewrote stored permission status or revision")

    cutoff = rows(s.f, "SELECT clock_timestamp()+interval '5 seconds' AS deadline")[0]["deadline"]
    direct(s, end_at=cutoff.isoformat())
    value = proof(s)
    with connect(port, SERVICE_LOGINS["access_decision"], "permission_expiration_command") as conn:
        wait_for_clock(s.f.observer, cutoff - timedelta(seconds=1.8))
        response = command_decision(conn, s, value)
    assert_decision(s.f, response, value, s.uid, s.terminal.id, s.point, "GRANTED", zone="UTC")
    command = assert_binding(s.f, response["decision_id"], controller, s.terminal.id, s.point, "PASSWORD")
    require(command["expires_at"] == cutoff, "OPEN deadline did not clip to the permission end")
    wait_for_clock(s.f.observer, cutoff)
    require(acknowledge(port, controller, command["command_id"]) == "EXPIRED"
            and model.begin(command["command_id"]) == (False, ()), "Expired permission produced simulated movement")
    scope = window(command["requested_at"].astimezone(timezone.utc)-timedelta(seconds=1),
                   datetime.now(timezone.utc)+timedelta(seconds=1))
    history = read(s.f, COMMANDS, **scope, access_point_id=s.point, status="EXPIRED")["items"]
    require(len(history) == 1 and UUID(history[0]["command_id"]) == command["command_id"]
            and history[0]["acknowledged_at"] is None and history[0]["completed_at"] is not None
            and history[0]["provenance"] == "SIMULATED", "Expired OPEN lost protected history")
    audit = rows(s.f, """SELECT action,outcome,metadata FROM faceaccess.audit_log WHERE organization_id=%s
        AND target_type='gate_command' AND target_id=%s AND action IN
        ('step62_command_queued','step62_simulator_ack','step64_simulation_start','step64_simulation_result')
        ORDER BY audit_log_id""", s.f.org, command["gate_command_id"])
    require(audit == [dict(action="step62_command_queued", outcome="SUCCESS", metadata={}),
                      dict(action="step62_simulator_ack", outcome="DENIED", metadata={"reason": "EXPIRED"})],
            "Expired OPEN had an unexpected acknowledgement or movement receipt")

    plan, _ = plan_permission(s)
    change(s.f, "subscriptions/create", 201, user_id=s.uid, plan_id=plan)
    overlap_end = rows(s.f, "SELECT clock_timestamp()+interval '5 seconds' AS deadline")[0]["deadline"]
    direct(s, end_at=overlap_end.isoformat())
    pair(s, "direct and plan permissions overlap", "GRANTED")
    wait_for_clock(s.f.observer, overlap_end)
    pair(s, "independent plan after direct expiry", "GRANTED")
    value = proof(s)
    with connect(port, SERVICE_LOGINS["access_decision"], "permission_independent_command") as conn:
        response = command_decision(conn, s, value)
    assert_decision(s.f, response, value, s.uid, s.terminal.id, s.point, "GRANTED", zone="UTC")
    independent = assert_binding(s.f, response["decision_id"], controller, s.terminal.id, s.point, "PASSWORD")
    require(independent["requested_at"] > overlap_end and independent["expires_at"] > overlap_end,
            "Fresh valid command inherited an expired grant deadline")
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 11,
                                     "commands": initial["commands"] + 2}, "Unexpected permission expiry record count")
    require(rows(s.f, "SELECT count(*) AS n FROM faceaccess.gate_event WHERE organization_id=%s",
                 s.f.org) == [{"n": 0}], "Expiry fixture produced a gate event")
    print("97 passed: five exact boundaries, both methods, observed expiry wait, clipped OPEN and independent grant",
          flush=True)


def browser_fallback_with_outage(s, result):
    original = s.pipeline.recognize
    calls = 0

    def fail_second_recognition(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            return RecognitionResult("UNAVAILABLE")
        return original(*args, **kwargs)

    with patch.object(s.pipeline, "recognize", side_effect=fail_second_recognition):
        terminal_browser(s, 98, phase="outage", expected=result)
    require(calls == 2, "Browser did not explicitly initiate both recognition attempts")


def verify_alternative_authentication(s, port):
    initial = counts(s.f)
    since = rows(s.f, "SELECT clock_timestamp() AS instant")[0]["instant"]
    grant = direct(s)
    browser_fallback_with_outage(s, "GRANTED")
    revoke_permission(s, grant)
    browser_fallback_with_outage(s, "DENIED")

    grant = direct(s)
    require(s.consent_change("withdraw", s.consent)["state"] == "CLOSED", "Consent did not withdraw")
    terminal_browser(s, 98, phase="withdrawn", expected="GRANTED")
    revoke_permission(s, grant)
    terminal_browser(s, 98, phase="withdrawn", expected="DENIED")

    # Keep authorization otherwise eligible so this checks credential revocation independently of grants.
    direct(s)
    control, subject_http, *_ = start_subjects(s.f, port, {"visitor-revoke": (s.user, s.identity_password)})
    token = control.call("authenticate", account="visitor-revoke", password=s.identity_password)["token"]
    intent = dict(token=token, action="revoke")
    challenge = control.call("view", **intent)["challenge"]
    evidence = control.call("confirm", **intent, challenge=challenge, confirmed=True)["evidence_id"]
    value = proof(s)
    request = uuid4()
    subject_http("/subjects/terminal-password/revoke", dict(request_id=str(request), evidence_id=evidence), 204, token=token)
    require(rows(s.f, """SELECT (metadata->>'expires_at')::timestamptz>clock_timestamp() AS fresh
        FROM faceaccess.audit_log WHERE organization_id=%s AND action='term53_result' AND request_id=%s""",
        s.f.org, value["attempt_id"]) == [{"fresh": True}], "The previous proof expired before revocation was tested")
    authorize(s, value, 403)
    terminal_browser(s, 98, phase="revoked")
    require(rows(s.f, """SELECT 1 AS revoked FROM faceaccess.audit_log a JOIN faceaccess.user_credential c
        ON c.organization_id=a.organization_id AND c.credential_id=a.target_id
        WHERE a.organization_id=%s AND a.request_id=%s AND a.action='term53_revoked' AND a.outcome='SUCCESS'
        AND c.user_id=%s AND c.revoked_at IS NOT NULL""", s.f.org, request, s.uid) == [{"revoked": 1}],
        "Subject revocation lacked a protected credential receipt")
    verify_decision_history(s, [
        ("FACE", "GRANTED"), ("PASSWORD", "GRANTED"), ("PASSWORD", "GRANTED"),
        ("FACE", "DENIED"), ("PASSWORD", "DENIED"), ("PASSWORD", "DENIED"),
        ("PASSWORD", "GRANTED"), ("PASSWORD", "DENIED"),
    ], since)
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 8}
            and rows(s.f, "SELECT count(*) AS n FROM faceaccess.gate_event WHERE organization_id=%s", s.f.org) == [{"n": 0}],
            "Alternative authentication created unexpected decisions, sessions or simulator activity")
    print("98 passed: explicit Chrome fallback, paired permissions, consent withdrawal, live proof revocation and history",
          flush=True)


def verify_access_logging(s, port):
    time_zone = "America/New_York"
    initial = counts(s.f)
    since = rows(s.f, "SELECT clock_timestamp() AS instant")[0]["instant"]
    password_result(s, "DENIED", time_zone=time_zone)
    face_result(s, "DENIED", time_zone=time_zone)
    direct(s)
    password = password_result(s, "GRANTED", time_zone=time_zone)
    facial = face_result(s, "GRANTED", time_zone=time_zone)
    before = counts(s.f)
    authorize(s, password, 403)
    face(s, facial, 503)
    expected = [("PASSWORD", "DENIED"), ("FACE", "DENIED"), ("PASSWORD", "GRANTED"), ("FACE", "GRANTED")]
    require(counts(s.f) == before, "Replay appended an extra access decision, command or session")
    verify_decision_history(s, expected, since, time_zone=time_zone)

    failed = uuid4()
    with audit_failure(s.f.observer, "step61_biometric_access_decision"):
        face(s, failed, 503)
    require(counts(s.f) == before and not rows(s.f, """SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s
        AND action='step61_biometric_access_decision' AND metadata->>'attempt_id'=%s""", s.f.org, str(failed)),
        "Audit rollback left a committed decision or receipt")
    face_result(s, "GRANTED", time_zone=time_zone)
    records, history_by_id = verify_decision_history(s, expected + [("FACE", "GRANTED")], since, time_zone=time_zone)
    fields = {"access_log_id", "occurred_at", "recorded_at", "location_time_zone", "user_id", "anonymized",
              "access_point_id", "device_id", "result", "reason_code", "authentication_method", "liveness_result"}
    require(all(set(item) == fields for item in history_by_id.values()), "Protected history exposed additional fields")

    denied = records[0]
    instant = denied["occurred_at"].astimezone(timezone.utc)
    tick = timedelta(microseconds=1)
    path = "access-history/list"
    filters = dict(access_point_id=s.point, authentication_method="PASSWORD", result="DENIED")
    included = window(instant, instant+tick)
    excluded = window(instant-tick, instant)
    record_id = denied["access_log_id"]
    require(s.f.call(path, **included, **filters)["items"] == [history_by_id[record_id]]
            and not s.f.call(path, **excluded, **filters)["items"]
            and not s.f.call(path, **included, **(filters | {"authentication_method": "FACE"}))["items"],
            "History violated exact time, point, method or result filtering")
    # Project an anonymized synthetic row through the existing read path without changing the retention policy.
    s.f.observer.execute("""UPDATE faceaccess.access_log SET user_id=NULL,user_anonymized_at=clock_timestamp()
        WHERE organization_id=%s AND access_log_id=%s""", (s.f.org, record_id))
    require(s.f.call(path, **included, **filters)["items"] ==
            [history_by_id[record_id] | {"user_id": None, "anonymized": True}]
            and not s.f.call(path, **included, **filters, user_id=s.uid)["items"],
            "Anonymized history lost data or remained attributable to the subject")
    s.f.observer.execute("""DELETE FROM faceaccess.role_capability WHERE organization_id=%s
        AND role_id=%s AND capability_code='view_access_logs'""", (s.f.org, s.f.roles["Administrator"]))
    s.f.call(path, 403, **included, **filters)
    require(counts(s.f) == initial | {"access_decisions": initial["access_decisions"] + 5}
            and rows(s.f, "SELECT count(*) AS n FROM faceaccess.gate_event WHERE organization_id=%s",
                     s.f.org) == [{"n": 0}], "Decision-only logging produced unexpected records or movement")
    print("100 passed: four paired decisions, one recovery, exact history, anonymization, privacy, replay and rollback",
          flush=True)


def verify_authorization_handoff(s, port, admin):
    from gate_command_acceptance import ack_order

    SERVICE_LOGINS["gate_simulator"] = "fa_step43_gate_simulator"
    f = s.f
    permission = direct(s)
    certs, origin, peers = camera_listener(f)
    controller = device_peer(f, certs, origin, peers, s.point, "GATE_CONTROLLER")
    since = datetime.now(timezone.utc).replace(microsecond=0)
    value = proof(s)
    initial = authorize(s, value)
    assert_decision(f, initial, value, s.uid, s.terminal.id, s.point, "GRANTED", zone="UTC")
    cancelled = assert_binding(f, initial["decision_id"], controller, s.terminal.id, s.point, "PASSWORD")
    session = jwt.decode(f.token, options={"verify_signature": False})
    actor = (f.org, int(session["sid"]), f.subject.user_id, session["exp"])
    mutation = ("permission_admin", "admin_permission_change", (*actor, "suspend", uuid4(),
                permission["permission_id"], datetime.fromisoformat(permission["updated_at"]),
                None, None, None, None, None, None, None))
    ack_order(f, port, controller, cancelled, mutation, ack_first=False)
    advance, model = harness_simulation(port, controller)
    require(model.begin(cancelled["command_id"]) == (False, ()) and not rows(f, """
        SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s AND target_id=%s
        AND action='step64_simulation_start' UNION ALL SELECT 1 FROM faceaccess.gate_event
        WHERE organization_id=%s AND gate_command_id=%s""",
        f.org, cancelled["gate_command_id"], f.org, cancelled["gate_command_id"]),
        "Cancelled OPEN left a movement start or outcome")

    direct(s)
    value = proof(s)
    result = authorize(s, value)
    assert_decision(f, result, value, s.uid, s.terminal.id, s.point, "GRANTED", zone="UTC")
    accepted = assert_binding(f, result["decision_id"], controller, s.terminal.id, s.point, "PASSWORD")
    require(acknowledge(port, controller, accepted["command_id"]) == "ACKNOWLEDGED"
            and model.begin(accepted["command_id"]) == (True, ()), "Fresh password OPEN could not start")
    outcome = advance()
    require(model.record(outcome) == "COMPLETED", "Fresh password OPEN did not finish")
    assert_completed_open(s, controller, accepted, outcome)

    scope = window(since, datetime.now(timezone.utc) + timedelta(seconds=1))
    filters = dict(scope, access_point_id=s.point)
    decisions = f.call("access-history/list", **filters)["items"]
    commands = read(f, COMMANDS, **filters)["items"]
    events = read(f, EVENTS, **filters)["items"]
    require({(x["access_log_id"], x["authentication_method"], x["result"]) for x in decisions}
            == {(cancelled["access_log_id"], "PASSWORD", "GRANTED"), (accepted["access_log_id"], "PASSWORD", "GRANTED")}
            and len(decisions) == 2 and len(commands) == 2
            and {x["gate_command_id"]: x["status"] for x in commands}
            == {cancelled["gate_command_id"]: "CANCELLED", accepted["gate_command_id"]: "COMPLETED"}
            and [x["gate_command_id"] for x in events] == [accepted["gate_command_id"]],
            "Protected history did not reconcile the two handoffs")
    with api_fixture(port, admin, history=True, gate_history=True) as foreign:
        # Query the same window with no point filter so the tenant policy controls the result.
        require(foreign.org != f.org and not foreign.call("access-history/list", **scope)["items"]
                and not read(foreign, COMMANDS, **scope)["items"] and not read(foreign, EVENTS, **scope)["items"],
                "Foreign tenant history exposed a protected handoff")
    print("102 passed: authorization change won observed lock wait, one fresh OPEN, two decisions, isolated history",
          flush=True)


if __name__ == "__main__":
    port, admin, selection = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    cases = {"90": identity, "91": verify_permissions, "92": partial(verify_subscriptions, admin=admin),
             "93": verify_schedules, "94": verify_decision_engine, "95": verify_granted_workflow,
             "96": verify_denied_workflow, "97": verify_permission_expiration, "98": verify_alternative_authentication,
             "100": verify_access_logging, "102": partial(verify_authorization_handoff, admin=admin)}
    groups = {"combined": ("90", "91", "92"), "combined-93-95": ("93", "94", "95"),
              "combined-96-98": ("96", "97", "98"), "combined-99-100": ("99", "100"),
              "combined-101-105": ("101", "102", "103", "104", "105"),
              "combined-103-105": ("103", "104", "105"),
              "combined-106-110": ("106", "107", "108", "109", "110"),
              "combined-111-115": ("111", "112", "113", "114", "115")}
    for step in groups.get(selection, (selection,)):
        if step == "114":
            from frontend_design_checkpoint import verify_layout

            verify_layout(port, admin)
            continue
        if step == "115":
            from administrator_web_acceptance import run as verify_frontend

            verify_frontend(port, admin, 115)
            continue
        if step == "113":
            from notification_outage_checkpoint import verify_notification_outage

            verify_notification_outage(port, admin)
            continue
        if step == "112":
            from notification_history_checkpoint import verify_history

            verify_history(port, admin)
            continue
        if step == "111":
            from notification_worker_acceptance import verify_worker_recovery

            verify_worker_recovery(port, admin)
            continue
        if step == "110":
            from notification_template_acceptance import verify_templates

            verify_templates(port, admin)
            continue
        if step == "108":
            from notification_reminder_acceptance import verify_reminders

            verify_reminders(port, admin)
            continue
        if step in {"106", "107", "109"}:
            from notification_lifecycle_acceptance import verify_channel_routing, verify_consent, verify_security_alerts

            {"106": verify_consent, "107": verify_channel_routing, "109": verify_security_alerts}[step](port, admin)
            continue
        if step in {"103", "104", "105"}:
            from notification_provider_workflow_acceptance import verify_service, verify_smtp, verify_whatsapp

            {"103": verify_service, "104": verify_smtp, "105": verify_whatsapp}[step](port, admin)
            continue
        if step == "101":
            from gate_workflow_acceptance import verify_simulation

            verify_simulation(port, admin)
            continue
        if step == "99":
            from manual_access_workflow_acceptance import run

            run(port, admin)
            continue
        with fixture(port, admin, gate_history=step in {"95", "97", "102"}, history=step in {"96", "98", "100", "102"},
                     simulated_commands=step in {"96", "102"},
                     time_zone="America/New_York" if step == "100" else "UTC") as scenario:
            cases[step](scenario, port)
