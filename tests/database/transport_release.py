"""Step 164. Isolated chain validation and live device admission. No machine trust writes."""
import ipaddress
import os
import socket
import ssl
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage

from activation_concurrency import require
from backend.device_tls import _verified_peer
from device_management_acceptance import Contract, controller_boot, transport_and_expiry
from device_management_smoke import LocalCertificates, device_call, run as device_run, write_pem
from terminal_password_smoke import counts, enroll_terminal

HOST = "127.0.0.1"


def leaf(authority, name, offset, lifetime, client=False, wrong=False):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    purpose = Usage.CLIENT_AUTH if client != wrong else Usage.SERVER_AUTH
    san = x509.UniformResourceIdentifier("urn:faceaccess:device:1:2") if client else x509.IPAddress(ipaddress.ip_address(HOST))
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,name)]))
            .issuer_name(authority.ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now+timedelta(seconds=offset)).not_valid_after(now+timedelta(seconds=lifetime))
            .add_extension(x509.SubjectAlternativeName([san]),False)
            .add_extension(x509.ExtendedKeyUsage([purpose]),True).sign(authority.ca_key,hashes.SHA256()))
    return write_pem(authority.directory/(name+".pem"),key,cert)


def handshake(server, trust, credential=None, client_trust=None, hostname=HOST):
    # Drive both halves to completion. A TLS 1.3 client can finish before server rejection.
    provider = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    provider.minimum_version = ssl.TLSVersion.TLSv1_3
    provider.load_cert_chain(*server)
    caller = ssl.create_default_context(cafile=trust)
    if client_trust:
        provider.verify_mode = ssl.CERT_REQUIRED
        provider.load_verify_locations(cafile=client_trust)
        if credential:
            caller.load_cert_chain(*credential)
    a,b,c,d = (ssl.MemoryBIO() for _ in range(4))
    left = caller.wrap_bio(a,b,server_hostname=hostname)
    right = provider.wrap_bio(c,d,server_side=True)
    for _ in range(12):
        done = 0
        for peer,outgoing,incoming in ((left,b,c),(right,d,a)):
            try:
                peer.do_handshake()
                done += 1
            except ssl.SSLWantReadError:
                pass
            if outgoing.pending:
                incoming.write(outgoing.read())
        if done == 2:
            require(left.version() == "TLSv1.3", "Protocol mismatch")
            return (right if client_trust else left).getpeercert(binary_form=True)
    raise AssertionError("TLS handshake stalled")


def reject(*args, **kwargs):
    try:
        handshake(*args, **kwargs)
    except ssl.SSLError:
        return
    raise AssertionError("Unexpected trusted chain")


def matrix(root):
    from backend.offline_configuration import _baseline
    trust = _baseline()["transport"]
    authorities = []
    for name in ("web_trust","database_trust","device_trust","client_trust"):
        name = trust[name]
        directory = root/name
        directory.mkdir()
        authorities.append(LocalCertificates(directory))
    server = leaf(authorities[2], "deviceEndpoint", -30, 300)
    for index, authority in enumerate(authorities):
        client = index == 3
        def verify(candidate, ca, denied=False):
            operation = reject if denied else handshake
            if client:
                return operation(server,authorities[2].ca_path,candidate,ca)
            return operation(candidate,ca)
        active = leaf(authority,"active",-30,120,client)
        original = verify(active,authority.ca_path)
        for foreign in authorities:
            if foreign != authority:
                verify(active,foreign.ca_path,True)
        for fields in (("expired",-60,-10,client),("future",60,120,client),("wrong",-30,120,client,True)):
            verify(leaf(authority,*fields),authority.ca_path,True)
        if not client:
            reject(active,authority.ca_path,hostname="wrong.invalid")
        else:
            verify(None,authority.ca_path,True)
        require(verify(active,authority.ca_path)==original,"Invalid candidate displaced active key")
        replacement = leaf(authority,"renewal",-10,300,client)
        require(verify(replacement,authority.ca_path)!=original,"Renewal retained old certificate")
    print("164 passed: four trust domains, twelve swaps, validity, purpose and renewal",flush=True)


def exercise(f, port, origin, certs):
    c = Contract(f,port,origin,certs)
    site = c.mutate("facilities/locations/create",201,name="TLS",address="Synthetic",time_zone="UTC")
    zone = c.mutate("facilities/zones/create",201,location_id=site["location_id"],name="TLS",description=None)
    point = c.mutate("facilities/access-points/create",201,zone_id=zone["zone_id"],name="TLS",type="GATE")["access_point_id"]
    before = counts(f)
    transport_and_expiry(c,point)
    controller_boot(c,point)
    a,b = [enroll_terminal(f,certs,origin,point) for _ in range(2)]
    path = urlsplit(origin)
    # Cross the actual listeners in both directions without sending credentials.
    for endpoint, expected, foreign, route in (
            (path, a.context, f.context, "/admin/probe"),
            (urlsplit(f.origin), f.context, a.context, "/device/identity")):
        with closing(HTTPSConnection(endpoint.netloc, context=foreign, timeout=4)) as wrong:
            try:
                wrong.connect()
            except ssl.SSLCertVerificationError:
                pass
            else:
                raise AssertionError("Foreign server trust accepted")
        with closing(HTTPSConnection(endpoint.netloc, context=expected, timeout=4)) as right:
            headers = {"Content-Type":"application/json"}
            if expected is f.context:
                headers.update({"Origin":f.origin,"X-FaceAccess-Activation":"1"})
            right.request("POST", route, b"{}", headers)
            reply = right.getresponse()
            reply.read()
            require(reply.status == 404, "Foreign API mounted")
    print("164 channels: both actual server trust swaps and foreign routes rejected", flush=True)
    old = certs.context()
    old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        with closing(HTTPSConnection(path.netloc,context=old,timeout=4)) as test:
            test.connect()
    except ssl.SSLError:
        pass
    else:
        raise AssertionError("TLS downgrade")
    with socket.create_connection((HOST,path.port),timeout=4) as plain:
        plain.sendall(b"POST /device/identity HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-Proto: https\r\n\r\n")
        try:
            require(not plain.recv(1024),"Plaintext accepted")
        except ConnectionResetError:
            pass
    class Resumed:
        def version(self):
            return "TLSv1.3"
        session_reused = True
    require(_verified_peer(Resumed()) is None,"Resumption admitted")
    with closing(HTTPSConnection(path.netloc,context=a.context,timeout=4)) as connection:
        connection.connect()
        sock = connection.sock
        def live(status):
            f.now[0] += 300
            connection.request("POST","/device/identity",b"{}",{"Content-Type":"application/json",
                "X-Forwarded-Proto":"http","X-Device-Organization":"999"})
            response = connection.getresponse()
            response.read()
            require(response.status == status and connection.sock is sock,"Existing connection mismatch")
        live(200)
        require(not sock.session.has_ticket and not sock.session_reused, "Reusable device session")
        until = datetime.fromisoformat(a.until)
        # Parse the exact enrolled leaf instead of assuming the wall-clock issue instant.
        for path_to_cert in certs.directory.glob("*.pem"):
            cert = x509.load_pem_x509_certificate(path_to_cert.read_bytes())
            if cert.fingerprint(hashes.SHA256()).hex() == a.fingerprint:
                start = cert.not_valid_before_utc
                break
        else:
            raise AssertionError("Missing enrolled leaf")
        tick = timedelta(microseconds=1)
        for instant,status in ((start-tick,403),(start,200),(until-tick,200),(until,403)):
            with patch("backend.device_tls.datetime") as clock:
                clock.now.return_value = instant
                live(status)
        rev = f.call("devices/get",device_id=a.id)["revision"]
        c.mutate("devices/retire",device_id=a.id,expected_revision=rev)
        live(403)
    device_call(f,origin,a.context,"identity",403,{})
    device_call(f,origin,b.context,"identity",200,{})
    require(counts(f)==before,"Unexpected access side effects")
    print("164 passed: exact leaf boundaries, same-socket revocation, reconnect and sibling",flush=True)


def run(port, admin):
    with TemporaryDirectory(dir=Path(os.environ["PGPASSFILE"]).parent) as tmp:
        matrix(Path(tmp))
    device_run(port,admin,acceptance=exercise)
