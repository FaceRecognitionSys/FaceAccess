"""Focused Step 59.1 checks with isolated PostgreSQL, mTLS, and synthetic vectors."""

import base64
import multiprocessing as mp
import secrets
import socket
import struct
import sys
import time
import traceback
from dataclasses import replace
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from uuid import UUID, uuid4

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Request

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import process
from backend.activation_crypto import VerificationUnavailable, new_token
from backend.activation_runtime import PrivateClient
from backend.biometric_custody import synthetic_vector, template_aad
from backend.device_tls import _PEER, create_device_server
from backend.recognition_custody import RECOGNITION_REQUEST_LIMIT, recognition_custody_provider
from backend.recognition_reader import RecognitionReader
from biometric_management_smoke import change, rows, subject_provider
from device_management_smoke import LocalCertificates, device_call
from facial_enrollment_smoke import confirm
from role_administration_smoke import permission_denied
from terminal_password_smoke import enroll_terminal
from user_management_api_smoke import api_fixture


def camera_listener(f, **certificate_options):
    certs = LocalCertificates(Path(f.stack.enter_context(TemporaryDirectory(dir=f.root))), **certificate_options)
    sock = f.stack.enter_context(socket.socket())
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    port = sock.getsockname()[1]
    server = create_device_server(f.device_identity, port=port, certificate=certs.server,
                                  private_key=certs.server_key, client_ca=str(certs.ca_path))
    peers = []

    @server.config.app.post("/device/test-recognition-peer")
    def verified_peer(request: Request):
        peers.append(request.scope[_PEER])
        return {"verified": True}

    thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    def stop():
        server.should_exit = True
        thread.join(10)
        require(not thread.is_alive(), "Disposable TLS listener failed to stop")

    f.stack.callback(stop)
    deadline = time.monotonic()+8
    while not server.started and thread.is_alive() and time.monotonic()<deadline:
        time.sleep(.05)
    require(server.started, "Disposable TLS listener did not start")
    return certs, f"https://127.0.0.1:{port}", peers


def grant_consent(f, port, subject):
    phrase = "Synthetic recognition fixture " + new_token()
    _, control, _, _ = subject_provider(f, port, {"fixture": (subject, phrase)})
    token = control.call("authenticate", account="fixture", password=phrase)["token"]
    proof = confirm(control, token, "grant", policy_version="isolated-v1")
    with connect(port, SERVICE_LOGINS["bio_consent"], "recognition_consent") as conn:
        granted = api(conn, "apply_biometric_consent",
                      (f.org, subject, uuid4(), UUID(proof["evidence_id"]), "grant", None, "isolated-v1"))
    return granted["apply_biometric_consent"]["consent_id"]


def exact_privileges(f, port, binding):
    login = SERVICE_LOGINS["recognition_reader"]
    require({r["proname"] for r in rows(f, """SELECT proname FROM pg_proc
        WHERE pronamespace='faceaccess_api'::regnamespace AND has_function_privilege(%s,oid,'EXECUTE')""", login)}
        == {"snapshot_facial_recognition", "revalidate_facial_recognition"}, "Reader has different executable routines")
    owner_access = rows(f, """SELECT rolcanlogin,rolbypassrls,rolsuper,rolcreaterole
        FROM pg_roles WHERE rolname='faceaccess_recognition_owner'""")
    require(owner_access == [dict(rolcanlogin=False, rolbypassrls=False, rolsuper=False, rolcreaterole=False)],
            "Routine owner has elevated role attributes")
    for role, query in (
        ("recognition_reader", "SELECT embedding_encrypted FROM faceaccess.face_data"),
        ("recognition_reader", "SELECT faceaccess.set_tenant_context(1)"),
        ("recognition_reader", "SET ROLE faceaccess_recognition_owner"),
        ("recognition_reader", "SELECT faceaccess_api.verify_device(1,1,NULL,now())"),
        ("recognition_reader", "SELECT faceaccess_auth_internal.recognition_candidates(1,1,NULL,now(),true)"),
        ("device_identity", "SELECT faceaccess_api.snapshot_facial_recognition(1,1,NULL,now())"),
        ("bio_admin", "SELECT faceaccess_api.snapshot_facial_recognition(1,1,NULL,now())"),
    ):
        permission_denied(port, role, query)

    with connect(port, login, "recognition_reused") as conn:
        require(api(conn, "snapshot_facial_recognition", binding)["snapshot_facial_recognition"]["status"] == "READY",
                "Reader could not retrieve its own tenant")
        conn.commit()
        require(conn.execute("SELECT nullif(current_setting('app.organization_id',true),'') IS NULL AS clear")
                .fetchone()["clear"], "Reader retained tenant context")
        require(api(conn, "snapshot_facial_recognition", (f.foreign.organization_id, *binding[1:]))
                ["snapshot_facial_recognition"] is None, "Reused reader accepted a foreign tenant")
    with connect(port, f.observer.info.user, "recognition_rls") as conn:
        conn.execute("SELECT faceaccess.set_tenant_context(%s)", (f.foreign.organization_id,))
        conn.execute("SET LOCAL ROLE faceaccess_recognition_owner")
        require(not conn.execute("SELECT face_data_id FROM faceaccess.face_data WHERE organization_id=%s",
                                 (f.org,)).fetchall(), "Routine owner read another tenant under forced RLS")
    require(rows(f, """SELECT count(*) AS n,bool_and(relrowsecurity AND relforcerowsecurity) AS forced
        FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' AND relname<>'schema_migrations'""")
        == [dict(n=23, forced=True)], "Application tables or forced RLS changed")


def custody_checks(f, snapshot, org):
    peer, child = mp.get_context("spawn").Pipe()
    template = snapshot["templates"][0]
    alternate = AESGCM.generate_key(bit_length=256)
    keys = {(org, template["key_ref"]): f.biometric_key, (org, "fixture-alternate"): alternate,
            (f.foreign.organization_id, template["key_ref"]): alternate}
    with process(recognition_custody_provider, (child, keys)), peer:
        child.close()
        client = PrivateClient(peer, request_limit=RECOGNITION_REQUEST_LIMIT)
        query = base64.b64encode(synthetic_vector("basis-0")).decode("ascii")

        def call(templates, operation="match", tenant=org):
            return client.call(operation, org=tenant, query_embedding=query, templates=templates)

        def denied(templates, operation="match", tenant=org):
            try:
                call(templates, operation, tenant)
            except VerificationUnavailable:
                return
            raise AssertionError("Custody accepted an invalid operation, binding, or payload")

        require(call([template]) == {"outcome": "MATCH", "subject_id": template["subject"]},
                "Authenticated synthetic template did not match at the private boundary")
        require(call([]) == {"outcome": "UNKNOWN", "subject_id": None}, "Empty custody job did not return UNKNOWN")
        require(call([template]*1000) == {"outcome": "MATCH", "subject_id": template["subject"]},
                "Bounded private channel did not support 1,000 candidates")
        denied([template]*1001)
        denied([template], "decrypt")
        denied([template], "seal")
        denied([template], tenant=f.foreign.organization_id)
        denied([template | {"org": f.foreign.organization_id}], tenant=f.foreign.organization_id)
        for field, substituted in (
            ("binding", str(uuid4())), ("subject", template["subject"]+1), ("consent", template["consent"]+1),
            ("key_ref", "fixture-alternate"), ("key_ref", "missing"), ("encryption_version", 2),
            ("model_name", "alternate"), ("model_version", "2000jan"), ("dimension", 127),
            ("envelope", base64.b64encode(secrets.token_bytes(540)).decode("ascii")),
        ):
            denied([template | {field: substituted}])
        cipher = AESGCM(f.biometric_key)
        aad = template_aad(org, template["subject"], template["consent"], template["binding"], template["key_ref"])
        for components in ((0.0,)*128, (2.0,)+(0.0,)*127, (float("nan"),)+(0.0,)*127):
            nonce = secrets.token_bytes(12)
            invalid = nonce + cipher.encrypt(nonce, struct.pack("<128f", *components), aad)
            denied([template | {"envelope": base64.b64encode(invalid).decode("ascii")}])
        require(call([template])["outcome"] == "MATCH", "Custody did not recover after invalid requests")


def verify_candidates(f, reader, camera, subject, consent):
    snapshot = reader.snapshot(camera)
    require(snapshot["status"] == "READY" and len(snapshot["templates"]) == 1
            and reader.revalidate(camera, snapshot["snapshot"]), "Eligible encrypted template did not revalidate")
    values = (f.org, subject, consent)
    f.observer.execute("""INSERT INTO faceaccess.face_data(organization_id,user_id,consent_id,embedding_encrypted,model_name,
        model_version,embedding_dimension,encryption_key_ref,encryption_version,updated_at)
        VALUES(%s,%s,%s,%s,'SFace','2021dec',128,'fixture',1,CURRENT_TIMESTAMP)""", (*values, bytes(540)))
    require(reader.revalidate(camera, snapshot["snapshot"]), "Legacy unbound row affected the candidate set")

    old = rows(f, "SELECT expires_at,policy_document_hash FROM faceaccess.biometric_consent WHERE consent_id=%s", consent)[0]
    for column, altered in (
        ("expires_at", datetime.now(timezone.utc)),
        ("policy_document_hash", bytes(32)),
    ):
        statement = psycopg.sql.SQL("UPDATE faceaccess.biometric_consent SET {}=%s WHERE consent_id=%s").format(
            psycopg.sql.Identifier(column))
        f.observer.execute(statement, (altered, consent))
        require(reader.snapshot(camera)["templates"] == [] and not reader.revalidate(camera, snapshot["snapshot"]),
                "Ineligible consent was recognized")
        f.observer.execute(statement, (old[column], consent))
    f.observer.execute("UPDATE faceaccess.app_user SET is_active=false WHERE organization_id=%s AND user_id=%s", (f.org, subject))
    require(reader.snapshot(camera)["templates"] == [] and not reader.revalidate(camera, snapshot["snapshot"]),
            "Inactive subject remained eligible")
    f.observer.execute("UPDATE faceaccess.app_user SET is_active=true WHERE organization_id=%s AND user_id=%s", (f.org, subject))
    require(reader.revalidate(camera, snapshot["snapshot"]), "Restored eligible fixture did not revalidate")
    template = snapshot["templates"][0]
    envelope = base64.b64decode(template["envelope"], validate=True)
    mutated = bytes([envelope[0] ^ 1]) + envelope[1:]
    for ciphertext, expected in ((mutated, False), (envelope, True)):
        f.observer.execute("UPDATE faceaccess.face_data SET embedding_encrypted=%s WHERE organization_id=%s AND face_data_id=%s",
                           (ciphertext, f.org, template["template_id"]))
        require(reader.revalidate(camera, snapshot["snapshot"]) is expected,
                "Snapshot digest did not track an otherwise unchanged ciphertext")

    def add_templates(count):
        f.observer.execute("""INSERT INTO faceaccess.face_data(organization_id,user_id,consent_id,embedding_encrypted,model_name,
            model_version,embedding_dimension,encryption_key_ref,encryption_version,template_binding_id,updated_at)
            SELECT %s,%s,%s,%s,'SFace','2021dec',128,'fixture',1,gen_random_uuid(),CURRENT_TIMESTAMP FROM generate_series(1,%s)""",
                           (*values, bytes(540), count))

    add_templates(999)
    full = reader.snapshot(camera)
    require(full["status"] == "READY" and len(full["templates"]) == 1000 and reader.revalidate(camera, full["snapshot"])
            and not reader.revalidate(camera, snapshot["snapshot"]), "1,000 candidates or full-set change was misclassified")
    add_templates(1)
    require(reader.snapshot(camera) == {"status": "CAPACITY"} and not reader.revalidate(camera, full["snapshot"]),
            "Overflow disclosed a partially matched candidate set")
    return snapshot


def run(port, admin):
    SERVICE_LOGINS["recognition_reader"] = "fa_step43_recognition_reader"
    with api_fixture(port, admin, facilities=True, devices=True, biometrics=True) as f:
        certs, origin, peers = camera_listener(f)
        location = change(f, "facilities/locations/create", 201, name="Recognition fixture", address="Synthetic", time_zone="UTC")
        zone = change(f, "facilities/zones/create", 201, location_id=location["location_id"], name="Zone", description=None)
        point = change(f, "facilities/access-points/create", 201, zone_id=zone["zone_id"], name="Point", type="GATE")["access_point_id"]
        device = enroll_terminal(f, certs, origin, point, "CAMERA")
        terminal = enroll_terminal(f, certs, origin, point)
        second = enroll_terminal(f, certs, origin, point, "CAMERA")
        device_call(f, origin, device.context, "test-recognition-peer", 200, {})
        device_call(f, origin, terminal.context, "test-recognition-peer", 200, {})
        device_call(f, origin, second.context, "test-recognition-peer", 200, {})
        camera, other, second_camera = peers
        require(camera.organization == f.org and camera.device == device.id, "Camera binding did not come from TLS")
        reader = RecognitionReader(partial(connect, port, SERVICE_LOGINS["recognition_reader"], "recognition_reader"))
        empty = reader.snapshot(camera)
        require(empty["templates"] == [] and empty["point_id"] == point and reader.revalidate(camera, empty["snapshot"]),
                "Empty eligible set did not retain the verified camera point")
        for peer in (other, replace(camera, organization=f.foreign.organization_id),
                     replace(camera, fingerprint=secrets.token_hex(32)), replace(camera, expires=datetime.now(timezone.utc))):
            require(reader.snapshot(peer) is None and not reader.revalidate(peer, empty["snapshot"]),
                    "Unauthorized or stale device accepted")

        subject = change(f, "users/create", 201, role_id=f.roles["Visitor"], first_name="Synthetic",
                         last_name="Recognition", username="recognition-subject")["user_id"]
        consent = grant_consent(f, port, subject)
        change(f, "biometrics/templates/enroll", 201, user_id=subject, consent_id=consent, fixture="basis-0")
        require(not reader.revalidate(camera, empty["snapshot"]), "An empty snapshot survived a new candidate")
        exact_privileges(f, port, (f.org, camera.device, bytes.fromhex(camera.fingerprint), camera.expires))
        snapshot = verify_candidates(f, reader, camera, subject, consent)
        custody_checks(f, snapshot, f.org)
        revision = f.call("devices/get", device_id=device.id)["revision"]
        change(f, "devices/retire", device_id=device.id, expected_revision=revision)
        require(reader.snapshot(camera) is None and not reader.revalidate(camera, snapshot["snapshot"]),
                "Retired camera retained recognition privileges")
        require(reader.snapshot(second_camera) == {"status": "CAPACITY"}, "Active camera lost capacity response")
        point_row = f.call("facilities/access-points/get", access_point_id=point)
        change(f, "facilities/access-points/deactivate", access_point_id=point, expected_updated_at=point_row["updated_at"])
        require(reader.snapshot(second_camera) is None, "Inactive facility permitted recognition")
        require(rows(f, "SELECT count(*) AS n FROM faceaccess.gate_command") == [{"n": 0}]
                and rows(f, "SELECT count(*) AS n FROM faceaccess.access_log") == [{"n": 0}],
                "Recognition issued an access decision or gate command")
    print("59.1 passed: verified mTLS camera, forced RLS and exact grants, eligibility, capacity, revalidation and private custody")


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"59.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"59.1 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"59.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
