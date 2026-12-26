"""End-to-end access-control checks on disposable PostgreSQL and local mutual TLS."""

import os
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from access_decision_smoke import assert_decision, enrollment
from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import worker_options
from administrator_login_smoke import start_worker
from backend.activation_crypto import new_token
from backend.activation_runtime import PrivateClient
from backend.device_tls import DevicePeer
from backend.recognition_pipeline import isolated_recognition
from biometric_authorization_acceptance import ROUTINE, arguments, call, wait_for_advisory
from biometric_management_smoke import change, rows, subject_provider
from facial_enrollment_smoke import confirm
from permission_management_api_smoke import _UNBOUNDED
from recognition_consolidated import reference
from recognition_pipeline_smoke import insert_template
from subscription_management_api_acceptance import wait_for_clock
from terminal_password_smoke import counts, enroll_terminal, post, start_terminal
from tests.vision.synthetic_faces import challenge_frames
from user_management_api_smoke import api_fixture


@contextmanager
def fixture(port, admin):
    for role in ("recognition_reader", "biometric_authorization", "access_decision",
                 "terminal_setup", "terminal_evidence", "terminal_verify", "terminal_proof"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    models = Path(os.environ["FACEACCESS_VISION_MODELS"])
    key = AESGCM.generate_key(bit_length=256)
    with api_fixture(port, admin, facilities=True, devices=True, permissions=True, subscriptions=True) as f:
        user, password, _ = enrollment(f, port)
        uid = user["user_id"]
        site = change(f, "facilities/locations/create", 201, name="Synthetic acceptance",
                      address="Synthetic", time_zone="UTC")["location_id"]
        zone = change(f, "facilities/zones/create", 201, location_id=site, name="Entry", description=None)["zone_id"]
        point = change(f, "facilities/access-points/create", 201, zone_id=zone, name="Entry", type="GATE")["access_point_id"]
        phrase = "Synthetic fixture " + new_token()
        _, subject, _, _ = subject_provider(f, port, {"visitor": (uid, phrase)})
        token = subject.call("authenticate", account="visitor", password=phrase)["token"]

        def consent_change(action, consent=None):
            policy = "isolated-v1" if action == "grant" else None
            evidence = confirm(subject, token, action, consent_id=consent, policy_version=policy)
            return call(port, "bio_consent", "access_accept_consent", "apply_biometric_consent",
                        (f.org, uid, uuid4(), UUID(evidence["evidence_id"]), action, consent, policy))

        consent = consent_change("grant")["consent_id"]
        insert_template(f, key, uid, consent, reference(models))
        pipeline = f.stack.enter_context(isolated_recognition(models, challenge_frames(),
            db_options=worker_options(port, "recognition_reader", "access_accept"),
            authorization_db_options=worker_options(port, "biometric_authorization", "access_accept"),
            keys={(f.org, "recognition-fixture"): key}))
        worker, _ = start_worker(f.stack, port, "access_decision", f.limiter)
        certs, origin, *_ = start_terminal(f, port, access_decision=PrivateClient(worker), facial_recognition=pipeline)
        yield SimpleNamespace(f=f, uid=uid, zone=zone, site=site, point=point, certs=certs, origin=origin,
                              password=password, consent=consent, consent_change=consent_change,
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


def password_result(s, expected, *, terminal=None):
    terminal = terminal or s.terminal
    value = proof(s, terminal)
    response = authorize(s, value, context=terminal.context)
    assert_decision(s.f, response, value, s.uid, terminal.id, terminal.point, expected, zone="UTC")
    return value


def face_result(s, expected):
    attempt = uuid4()
    require(face(s, attempt) == {"result": expected}, "Facial response differed or exposed private fields")
    result = rows(s.f, """SELECT a.user_id,a.device_id,a.access_point_id,a.result,a.authentication_method,
        a.liveness_result,a.reason_code,b.outcome,b.metadata FROM faceaccess.access_log a
        JOIN faceaccess.audit_log b USING (organization_id,request_id) WHERE a.organization_id=%s
        AND b.action='step61_biometric_access_decision' AND b.metadata->>'attempt_id'=%s""", s.f.org, str(attempt))
    reason = "EFFECTIVE_PERMISSION" if expected == "GRANTED" else "NO_EFFECTIVE_PERMISSION"
    require(result == [dict(user_id=s.uid, device_id=s.camera.id, access_point_id=s.point,
        result=expected, authentication_method="FACE", liveness_result="PASSED", reason_code=reason,
        outcome="SUCCESS" if expected == "GRANTED" else "DENIED",
        metadata=dict(camera_id=s.camera.id, attempt_id=str(attempt), reason=reason))],
        "Facial decision or protected audit lost verified provenance")
    return attempt


def direct(s):
    return change(s.f, "access-permissions/create", 201, zone_id=s.zone, user_id=s.uid, **_UNBOUNDED)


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


if __name__ == "__main__":
    port = int(sys.argv[1])
    with fixture(port, sys.argv[2]) as scenario:
        {"90": identity, "91": verify_permissions}[sys.argv[3]](scenario, port)
