"""Focused Step 58.2 acceptance with synthetic frames and disposable PostgreSQL."""

import json
import math
import multiprocessing as mp
import os
import struct
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

import psycopg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_browser_integration import tls_server
from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import process, worker_options
from administrator_login_acceptance import audit_failure
from backend.activation_crypto import create_password_hash, new_token
from backend.activation_runtime import PrivateClient
from backend.biometric_custody import biometric_key_provider, template_aad
from backend.biometric_subject import create_subject_consent_app, run_subject_provider
from backend.facial_enrollment import EnrollmentSubjectProvider, create_subject_enrollment_app, run_facial_enrollment
from biometric_management_smoke import change, rows, subject_post, subject_provider
from role_administration_smoke import permission_denied
from tests.vision.synthetic_faces import portrait
from user_management_api_smoke import api_fixture

_ACTION = "bio58_template_enroll"


def synthetic_capture(reads, entered, resume):
    with reads.get_lock():
        reads.value += 1
    entered.set()
    if not resume.wait(timeout=5):
        raise OSError("Synthetic capture paused")
    return portrait()


def start_enrollment(f, port, accounts, key, fixture, *, source_factory=None):
    for role in ("face_enrollment_evidence", "face_enrollment"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    resolver, resolver_peer = mp.Pipe()
    control, control_peer = mp.Pipe()
    sealer, sealer_peer = mp.Pipe()
    worker, worker_peer = mp.Pipe()
    for conn in (control, worker):
        f.stack.callback(conn.close)
    provider = f.stack.enter_context(process(run_subject_provider,
        (resolver_peer, control_peer, worker_options(port, "face_enrollment_evidence", "582"), accounts),
        dict(provider_type=EnrollmentSubjectProvider, authority="face_enrollment_evidence")))
    resolver_peer.close()
    control_peer.close()
    custody = f.stack.enter_context(process(biometric_key_provider, (sealer_peer, key, "isolated-capture"),
                                           dict(capture_only=True)))
    sealer_peer.close()
    enrollment = f.stack.enter_context(process(run_facial_enrollment,
        (worker_peer, resolver, sealer, worker_options(port, "face_enrollment", "582"),
         Path(os.environ["FACEACCESS_VISION_MODELS"]), (fixture,)),
        dict(source_factory=source_factory)))
    worker_peer.close()
    resolver.close()
    sealer.close()
    require(len({provider.pid, custody.pid, enrollment.pid}) == 3, "Enrollment authorities shared a process")
    client = PrivateClient(worker)
    origin, context = f.stack.enter_context(tls_server(partial(create_subject_enrollment_app, enrollment=client), f.root))
    return PrivateClient(control), partial(enroll_post, origin, context), custody, client


def enroll_post(origin, context, token, fields, expected):
    request = Request(origin + "/biometrics/templates/enroll", json.dumps(fields).encode(),
                      {"Content-Type": "application/json", "Authorization": "Bearer " + token,
                       "Origin": origin, "X-FaceAccess-Activation": "1"})
    try:
        response = urlopen(request, context=context, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        require(response.status == expected and response.headers["Cache-Control"] == "no-store",
                f"Enrollment expected {expected}, received {response.status}")
        result = json.load(response)
        if expected >= 400:
            require(result == {"status": "denied"}, "Enrollment denial exposed private data")
        return result


def confirm(control, token, action, **scope):
    intent = dict(token=token, action=action, **scope)
    view = control.call("view", **intent)
    require(view is not None and view["purpose"] == "FACE_ENTRY", "Subject did not see the FACE_ENTRY purpose")
    require(control.call("confirm", **intent, challenge=view["challenge"], confirmed=False) is None,
            "Unconfirmed intent issued evidence")
    receipt = control.call("confirm", **intent, challenge=view["challenge"], confirmed=True)
    require(receipt is not None and control.call("confirm", **intent, challenge=view["challenge"], confirmed=True) is None,
            "Subject confirmation failed or was replayable")
    return receipt


def verify_template(f, key, user, consent, template):
    stored = rows(f, """SELECT embedding_encrypted,template_binding_id,encryption_key_ref
        FROM faceaccess.face_data WHERE organization_id=%s AND face_data_id=%s""", f.org, template)[0]
    envelope = stored["embedding_encrypted"]
    binding, key_ref = str(stored["template_binding_id"]), stored["encryption_key_ref"]
    cipher = AESGCM(key)
    plaintext = cipher.decrypt(envelope[:12], envelope[12:], template_aad(f.org, user, consent, binding, key_ref))
    require(len(envelope) == 540 and len(plaintext) == 512
            and math.isclose(math.hypot(*struct.unpack("<128f", plaintext)), 1.0, abs_tol=1e-6)
            and plaintext not in envelope, "Stored SFace payload did not match the authenticated envelope contract")
    try:
        cipher.decrypt(envelope[:12], envelope[12:], template_aad(f.foreign.organization_id, user, consent, binding, key_ref))
    except InvalidTag:
        pass
    else:
        raise AssertionError("The captured envelope decrypted under another tenant")
    return plaintext, envelope


def run(port, admin):
    with api_fixture(port, admin, biometrics=True) as f:
        uid, peer = [change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                            last_name=name, username=name)["user_id"] for name in ("camera-subject", "camera-peer")]
        phrases = ["Synthetic enrollment " + new_token() for _ in range(2)]
        identities = {"one": (uid, phrases[0]), "two": (peer, phrases[1])}
        browser, consent_control, consent_worker, _ = subject_provider(f, port, identities)
        consent_origin, consent_context = f.stack.enter_context(tls_server(
            partial(create_subject_consent_app, provider=browser, consent=consent_worker), f.root))
        consent_request = partial(subject_post, f, consent_origin, consent_context)
        consent_token = consent_control.call("authenticate", account="one", password=phrases[0])["token"]

        def consent_change(action, expected, **scope):
            proof = confirm(consent_control, consent_token, action, **scope)
            return consent_request(action, dict(request_id=str(uuid4()), **proof, **scope), consent_token, expected)

        consent = consent_change("grant", 201, policy_version="isolated-v1")["consent_id"]
        mp_context = mp.get_context("spawn")
        reads = mp_context.Value("i", 0)
        entered, resume = mp_context.Event(), mp_context.Event()
        resume.set()
        key = AESGCM.generate_key(bit_length=256)
        accounts = {name: (f.org, user, create_password_hash(phrase)) for name, (user, phrase) in identities.items()}
        control, enroll, custody, _ = start_enrollment(f, port, accounts, key, partial(synthetic_capture, reads, entered, resume))
        token = control.call("authenticate", account="one", password=phrases[0])["token"]
        peer_token = control.call("authenticate", account="two", password=phrases[1])["token"]
        second_session = control.call("authenticate", account="one", password=phrases[0])["token"]

        def enrollment_proof():
            return dict(consent_id=consent, **confirm(control, token, "enroll", consent_id=consent))

        proof = enrollment_proof()
        evidence = rows(f, """SELECT audit_log_id,metadata FROM faceaccess.audit_log
            WHERE organization_id=%s AND request_id=%s AND action='bio58_enrollment_evidence'""",
                        f.org, proof["evidence_id"])[0]
        recorded = evidence["metadata"]
        require(recorded["consent_id"] == consent and recorded["enrollment_request"] == proof["request_id"]
                and recorded["expires_at"] <= recorded["session_until"] and recorded["purpose"] == "FACE_ENTRY",
                "Enrollment evidence omitted its exact binding or deadline")
        for supplied in (f.token, consent_token, peer_token, second_session):
            enroll(supplied, proof, 403)
        enroll(token, proof | {"request_id": str(uuid4())}, 403)
        enroll(token, proof | {"consent_id": consent+1}, 403)
        enroll(token, proof | {"user_id": uid}, 422)
        require(reads.value == 0, "Authorization denial opened the capture source")

        for role, query in (
            ("face_enrollment", "SELECT embedding_encrypted FROM faceaccess.face_data"),
            ("face_enrollment", "SET ROLE faceaccess_face_enrollment_owner"),
            ("face_enrollment_evidence", "SELECT faceaccess_api.preflight_facial_enrollment(1,1,NULL,1,NULL,NULL)"),
            ("bio_admin", "SELECT faceaccess_api.preflight_facial_enrollment(1,1,NULL,1,NULL,NULL)"),
        ):
            permission_denied(port, role, query)
        with connect(port, SERVICE_LOGINS["face_enrollment"], "face582_foreign") as conn:
            args = (f.foreign.organization_id, uid, UUID(recorded["session_id"]), consent,
                    UUID(proof["request_id"]), UUID(proof["evidence_id"]))
            require(api(conn, "preflight_facial_enrollment", args)["preflight_facial_enrollment"] is None,
                    "Foreign tenant accepted protected enrollment evidence")
        original_hash = rows(f, """SELECT policy_document_hash FROM faceaccess.biometric_consent
            WHERE organization_id=%s AND consent_id=%s""", f.org, consent)[0]["policy_document_hash"]
        f.observer.execute("""UPDATE faceaccess.biometric_consent SET policy_document_hash=%s
            WHERE organization_id=%s AND consent_id=%s""", (bytes(32), f.org, consent))
        try:
            enroll(token, proof, 403)
            require(reads.value == 0, "A changed policy binding opened capture")
        finally:
            f.observer.execute("""UPDATE faceaccess.biometric_consent SET policy_document_hash=%s
                WHERE organization_id=%s AND consent_id=%s""", (original_hash, f.org, consent))

        with audit_failure(f.observer, _ACTION):
            enroll(token, proof, 503)
        require(not rows(f, "SELECT 1 FROM faceaccess.face_data WHERE organization_id=%s", f.org)
                and not rows(f, "SELECT 1 FROM faceaccess.audit_log WHERE organization_id=%s AND action=%s", f.org, _ACTION),
                "Audit failure left a template or consumed evidence")
        template = enroll(token, proof, 201)
        require(template["available"] and template["user_id"] == uid and template["consent_id"] == consent
                and template["embedding_dimension"] == 128 and template["model_version"] == "2021dec"
                and f.call("biometrics/templates/list", user_id=uid)["items"] == [template], "Safe template metadata differed")
        verify_template(f, key, uid, consent, template["template_id"])
        receipt = rows(f, """SELECT actor_user_id,target_id,request_id,metadata FROM faceaccess.audit_log
            WHERE organization_id=%s AND action=%s""", f.org, _ACTION)
        require(receipt == [dict(actor_user_id=uid, target_id=template["template_id"], request_id=UUID(proof["request_id"]),
                                 metadata=dict(consent_id=consent, evidence_audit_id=evidence["audit_log_id"]))],
                "Protected enrollment receipt contained unexpected metadata")
        completed_reads = reads.value
        enroll(token, proof, 403)
        require(reads.value == completed_reads, "Evidence replay opened a capture source")

        expired = enrollment_proof()
        f.observer.execute("""UPDATE faceaccess.audit_log
            SET metadata=jsonb_set(metadata,'{expires_at}',to_jsonb(statement_timestamp()))
            WHERE organization_id=%s AND request_id=%s AND action='bio58_enrollment_evidence'""",
            (f.org, expired["evidence_id"]))
        enroll(token, expired, 403)
        require(reads.value == completed_reads, "Expired evidence opened a capture source")

        proof = enrollment_proof()
        entered.clear()
        resume.clear()
        with ThreadPoolExecutor(max_workers=1) as tasks:
            pending = tasks.submit(enroll, token, proof, 403)
            try:
                require(entered.wait(4), "Authorized attempt did not reach capture")
                enrollment_proof()
            finally:
                resume.set()
            pending.result(timeout=10)
        require(f.call("biometrics/templates/list", user_id=uid)["items"] == [template],
                "Superseded subject evidence added a template")

        proof = enrollment_proof()
        entered.clear()
        resume.clear()
        with ThreadPoolExecutor(max_workers=1) as tasks:
            pending = tasks.submit(enroll, token, proof, 403)
            try:
                require(entered.wait(4), "Authorized attempt did not reach capture")
                consent_change("withdraw", 200, consent_id=consent)
            finally:
                resume.set()
            pending.result(timeout=10)
        require(not f.call("biometrics/templates/list", user_id=uid)["items"],
                "Withdrawal retained a template or allowed stale enrollment")

        consent = consent_change("grant", 201, policy_version="isolated-v1")["consent_id"]
        proof = enrollment_proof()
        custody.terminate()
        custody.join(3)
        enroll(token, proof, 503)
        require(not f.call("biometrics/templates/list", user_id=uid)["items"],
                "Custody outage left a template")
        absent((*phrases, token, peer_token, second_session, consent_token),
               json.dumps(rows(f, "SELECT metadata FROM faceaccess.audit_log WHERE organization_id=%s", f.org)))
        require(rows(f, """SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS rls
            FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r'
            AND relname<>'schema_migrations'""") == [{"n": 23, "rls": True}], "Application table or RLS baseline changed")
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.gate_command") == [{"n": 0}], "Enrollment created gate commands")

    print("58.2 passed: protected HTTPS, independent subject binding, real synthetic capture, AES-GCM storage, "
          "replay rejection, withdrawal, audit rollback, fail-closed custody loss and restricted roles", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"58.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"58.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"58.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
