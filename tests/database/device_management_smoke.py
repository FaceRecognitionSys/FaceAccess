"""Focused 51.1 acceptance with real TLS 1.3 client handshakes and separate DB workers."""

import ipaddress
import json
import socket
import ssl
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import uuid4

import jwt
import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from administrator_login_acceptance import audit_failure
from backend.device_tls import create_device_server
from backend.device_management_worker import enrollment_digest
from role_administration_smoke import permission_denied
from user_management_api_smoke import api_fixture


def write_pem(path, key, certificate):
    key_path = path.with_suffix(".key")
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return str(path), str(key_path)


def certificate(name, key, issuer=None, *, lifetime=timedelta(minutes=10)):
    now = datetime.now(timezone.utc)
    dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (x509.CertificateBuilder().subject_name(dn).issuer_name(issuer.subject if issuer else dn)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + lifetime))


class LocalCertificates:
    def __init__(self, directory, *, lifetime=timedelta(minutes=10)):
        self.directory = Path(directory)
        self.lifetime = lifetime
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        self.ca = certificate("Disposable isolated CA", self.ca_key, lifetime=lifetime).add_extension(
            x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(self.ca_key, hashes.SHA256())
        self.ca_path = self.directory / "ca.pem"
        self.ca_path.write_bytes(self.ca.public_bytes(serialization.Encoding.PEM))
        server_key = ec.generate_private_key(ec.SECP256R1())
        server = certificate("127.0.0.1", server_key, lifetime=lifetime).add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False
        ).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=True).sign(server_key, hashes.SHA256())
        self.server, self.server_key = write_pem(self.directory / "server.pem", server_key, server)

    def client(self, org, device, *, names=None, purpose=ExtendedKeyUsageOID.CLIENT_AUTH, trusted=True, expired=False,
               include_expiry=False, include_paths=False):
        key = ec.generate_private_key(ec.SECP256R1())
        # The isolated CA assigns the identity after examining the generated request.
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic device")
        ])).sign(key, hashes.SHA256())
        require(csr.is_signature_valid, "CSR proof failed")
        builder = certificate("Synthetic device", key, self.ca if trusted else None, lifetime=self.lifetime)
        if expired:
            now = datetime.now(timezone.utc)
            # Generate an expired leaf from scratch so validity fields are assigned only once.
            builder = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(self.ca.subject)
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now-timedelta(minutes=10)).not_valid_after(now-timedelta(minutes=1)))
        if names is None:
            names = [f"urn:faceaccess:device:{org}:{device}"]
        cert = builder.add_extension(x509.SubjectAlternativeName([
            x509.UniformResourceIdentifier(name) for name in names
        ]), critical=False).add_extension(x509.ExtendedKeyUsage([purpose]), critical=True).sign(
            self.ca_key if trusted else key, hashes.SHA256())
        paths = write_pem(self.directory / (uuid4().hex + ".pem"), key, cert)
        context = self.context()
        context.load_cert_chain(*paths)
        pair = (context, cert.fingerprint(hashes.SHA256()).hex())
        if include_expiry:
            pair = (*pair, cert.not_valid_after_utc.isoformat())
        return (*pair, paths) if include_paths else pair

    def context(self):
        context = ssl.create_default_context(cafile=self.server)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        return context


def device_call(f, origin, context, operation, expected, payload):
    f.now[0] += 300
    request = Request(origin + "/device/" + operation, json.dumps(payload).encode(),
                      {"Content-Type": "application/json", "X-Device-Organization": "999"})
    try:
        with urlopen(request, context=context, timeout=8) as response:
            require(response.status == expected and response.headers["Cache-Control"] == "no-store", "Device response differed")
            return json.load(response) if expected != 204 else None
    except HTTPError as response:
        require(response.code == expected and json.load(response) == {"status": "denied"}, "Device denial differed")
        return None


def queue_fixture(f, point, terminal):
    db, org = f.observer, f.org
    controller = db.execute("""INSERT INTO faceaccess.device(organization_id,access_point_id,device_type,name)
        VALUES (%s,%s,'GATE_CONTROLLER','Fixture controller') RETURNING device_id""", (org, point)).fetchone()["device_id"]
    source = db.execute("""INSERT INTO faceaccess.access_log(organization_id,device_id,access_point_id,request_id,occurred_at,
        location_time_zone,result,authentication_method,liveness_result)
        VALUES (%s,%s,%s,%s,clock_timestamp(),'UTC','GRANTED','NONE','NOT_APPLICABLE') RETURNING access_log_id""",
        (org, terminal, point, uuid4())).fetchone()["access_log_id"]
    commands = {}
    for kind, expected in (("OPEN", "CANCELLED"), ("CLOSE", "PENDING"), ("STOP", "PENDING")):
        command = db.execute("""INSERT INTO faceaccess.gate_command(organization_id,access_point_id,device_id,access_log_id,
            command_id,command_type,source,expires_at)
            VALUES (%s,%s,%s,%s,%s,%s,'AUTOMATIC',clock_timestamp()+interval '1 minute') RETURNING gate_command_id""",
            (org, point, controller, source if kind == "OPEN" else None, uuid4(), kind)).fetchone()["gate_command_id"]
        commands[command] = expected
    return commands


def run(port, admin, *, acceptance=None):
    with api_fixture(port, admin, facilities=True, devices=True, subscriptions=acceptance is not None,
                     permissions=acceptance is not None) as f, TemporaryDirectory(dir=f.root) as directory:
        certs = LocalCertificates(directory)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            device_port = sock.getsockname()[1]
            origin = f"https://127.0.0.1:{device_port}"
            server = create_device_server(f.device_identity, port=device_port, certificate=certs.server,
                                          private_key=certs.server_key, client_ca=str(certs.ca_path))
            thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 8
                while not server.started and thread.is_alive() and time.monotonic() < deadline:
                    time.sleep(.05)
                require(server.started, "Device TLS listener unavailable")
                exercise(f, port, origin, certs)
                if acceptance is not None:
                    acceptance(f, port, origin, certs)
            finally:
                server.should_exit = True
                thread.join(timeout=10)
                require(not thread.is_alive(), "Device listener did not stop")


def exercise(f, port, origin, certs):
    def mutate(path, status=200, **fields):
        return f.call(path, status, request_id=str(uuid4()), **fields)

    catalog = f.observer.execute("""SELECT count(*) AS tables,bool_and(relrowsecurity AND relforcerowsecurity) AS forced
        FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' AND relname<>'schema_migrations'""").fetchone()
    require(catalog == {"tables": 23, "forced": True}, "The 23-table forced-RLS baseline changed")
    site = mutate("facilities/locations/create", 201, name="Fixture", address="Synthetic", time_zone="UTC")
    zone = mutate("facilities/zones/create", 201, location_id=site["location_id"], name="Fixture", description=None)
    point = mutate("facilities/access-points/create", 201, zone_id=zone["zone_id"], name="Entry", type="GATE")
    pid = point["access_point_id"]
    metadata = dict(name="Synthetic terminal", serial_number=None, firmware_version=None)
    row = mutate("devices/register", 201, access_point_id=pid, device_type="TERMINAL", **metadata)
    did = row["device_id"]
    require(row["lifecycle"] == "PENDING" and row["revision"] == 1, "Registration was unexpectedly credentialed")
    require(f.call("devices/get", device_id=did) == row and f.call("devices/list", access_point_id=pid)["items"] == [row],
            "Read contract differs")
    f.call("devices/list", 403, organization=f.foreign.organization_id)
    f.call("devices/get", 422, device_id=True)
    row = mutate("devices/update", device_id=did, expected_revision=1, **dict(metadata, firmware_version="test"))
    mutate("devices/update", 403, device_id=did, expected_revision=1, **metadata)
    for role, statement in (
        ("device_admin", "SELECT * FROM faceaccess.device"),
        ("device_identity", "SELECT * FROM faceaccess_auth_internal.device_enrollment"),
        ("device_identity", "SET ROLE faceaccess_device_identity_owner"),
        ("device_admin", "SELECT faceaccess_api.verify_device(1,1,NULL,now())"),
        ("device_identity", "SELECT faceaccess_api.admin_device_read(1,1,1,1,NULL,0,NULL,NULL,NULL)"),
    ):
        permission_denied(port, role, statement)
    context, fingerprint = certs.client(f.org, did)
    other_context, _ = certs.client(f.org, did)
    try:
        device_call(f, origin, certs.context(), "identity", 403, {})
    except (URLError, OSError):
        pass
    else:
        raise AssertionError("Client certificate was optional")
    device_call(f, origin, context, "identity", 403, {})
    authorization = mutate("devices/authorize-enrollment", 201, device_id=did, expected_revision=row["revision"],
                           fingerprint=fingerprint)
    # Exercise an elapsed deadline without waiting for the configured full lifetime.
    f.observer.execute("""UPDATE faceaccess_auth_internal.device_enrollment
        SET created_at=clock_timestamp()-interval '2 seconds',expires_at=clock_timestamp()-interval '1 second'
        WHERE organization_id=%s AND device_id=%s AND state='OPEN'""", (f.org, did))
    old_secret = authorization["enrollment_secret"]
    device_call(f, origin, context, "enroll", 403, {"enrollment_secret": old_secret})
    authorization = mutate("devices/authorize-enrollment", 201, device_id=did, expected_revision=authorization["revision"],
                           fingerprint=fingerprint)
    secret = authorization["enrollment_secret"]
    payload = {"enrollment_secret": secret}
    device_call(f, origin, context, "enroll", 403, {"enrollment_secret": old_secret})
    device_call(f, origin, other_context, "enroll", 403, payload)
    with audit_failure(f.observer, "device_enrollment_consumed"):
        device_call(f, origin, context, "enroll", 503, payload)
    require(f.call("devices/get", device_id=did)["lifecycle"] == "PENDING", "Audit failure left a partial enrollment")
    with connect(port, SERVICE_LOGINS["device_identity"], "fixture_device_enrollment") as leader, ThreadPoolExecutor() as pool:
        staged = api(leader, "enroll_device", (f.org, did, bytes.fromhex(fingerprint),
                     datetime.now(timezone.utc)+timedelta(minutes=1), enrollment_digest(secret)))
        require(staged == {"enroll_device": {"enrolled": True}}, "Could not stage competing finalization")
        waiting = pool.submit(device_call, f, origin, context, "enroll", 204, payload)
        try:
            deadline = time.monotonic()+3
            while not f.observer.execute("""SELECT EXISTS (SELECT FROM pg_stat_activity
                WHERE application_name='runtime_device_identity_441' AND wait_event='advisory'
                AND %s=ANY(pg_blocking_pids(pid))) AS waiting""", (leader.info.backend_pid,)).fetchone()["waiting"]:
                require(time.monotonic()<deadline, "Independent enrollment did not wait on tenant lock")
                time.sleep(.02)
        finally:
            leader.rollback()
        waiting.result(timeout=8)
    device_call(f, origin, context, "enroll", 403, payload)
    identity = device_call(f, origin, context, "identity", 200, {})
    require(identity == dict(organization_id=f.org, device_id=did, access_point_id=pid, device_type="TERMINAL"),
            "Device identity was not derived from registered certificate")
    f.observer.execute("UPDATE faceaccess.location SET is_active=false WHERE organization_id=%s AND location_id=%s",
                       (f.org, site["location_id"]))
    device_call(f, origin, context, "identity", 403, {})
    f.observer.execute("UPDATE faceaccess.location SET is_active=true WHERE organization_id=%s AND location_id=%s",
                       (f.org, site["location_id"]))
    row = f.call("devices/get", device_id=did)
    require(row["lifecycle"] == "ENROLLED", "Enrollment status differs")
    mutate("devices/authorize-enrollment", 403, device_id=did, expected_revision=row["revision"], fingerprint=fingerprint)
    commands = queue_fixture(f, pid, did)
    with audit_failure(f.observer, "admin_device_retire"):
        mutate("devices/retire", 503, device_id=did, expected_revision=row["revision"])
    require(f.call("devices/get", device_id=did) == row, "Audit failure left a partial retirement")
    retired = mutate("devices/retire", device_id=did, expected_revision=row["revision"])
    require(retired["lifecycle"] == "RETIRED" and retired["revoked_at"] is not None, "Retirement was not terminal")
    device_call(f, origin, context, "identity", 403, {})
    require(f.call("devices/get", device_id=did) == retired, "Device historical identity was not retained")
    stored = f.observer.execute("""SELECT state,digest FROM faceaccess_auth_internal.device_enrollment
        WHERE organization_id=%s AND device_id=%s ORDER BY state""", (f.org, did)).fetchall()
    require(stored == [{"state": state, "digest": None} for state in ("CANCELLED", "CONSUMED")],
            "Terminal enrollment retained digest")
    rows = f.observer.execute("""SELECT gate_command_id,status FROM faceaccess.gate_command
        WHERE organization_id=%s AND access_point_id=%s""", (f.org, pid)).fetchall()
    require({item["gate_command_id"]: item["status"] for item in rows} == commands, "Unsafe command cancellation scope")
    sid = int(jwt.decode(f.token, options={"verify_signature": False})["sid"])
    session_times = f.observer.execute("""SELECT created_at,mfa_verified_at FROM faceaccess.auth_session
        WHERE organization_id=%s AND session_id=%s""", (f.org, sid)).fetchone()
    f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=clock_timestamp()-interval '6 minutes',
        mfa_verified_at=clock_timestamp()-interval '5 minutes 1 second' WHERE organization_id=%s AND session_id=%s""", (f.org, sid))
    f.call("devices/list")
    mutate("devices/register", 403, access_point_id=pid, device_type="TERMINAL", **metadata)
    f.observer.execute("""UPDATE faceaccess.auth_session SET created_at=%s,mfa_verified_at=%s
        WHERE organization_id=%s AND session_id=%s""", (*session_times.values(), f.org, sid))
    audits = f.observer.execute("SELECT action,metadata FROM faceaccess.audit_log WHERE organization_id=%s", (f.org,)).fetchall()
    absent((secret, old_secret, f.phrase, f.token), json.dumps(audits) +
           (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("51.1 passed: administrator lifecycle, real mTLS identity, certificate binding, expiry, replay, audit rollback and scoped retirement", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"51.1 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"51.1 database SQLSTATE {error.sqlstate}", file=sys.stderr)
        else:
            print(f"51.1 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
