"""Consolidated Step 51.2 acceptance with protected HTTPS and disposable PostgreSQL."""

import json
import sys
import socket
import ssl
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from urllib.error import URLError
from urllib.parse import urlsplit
from uuid import uuid4

import jwt
import psycopg
from cryptography.x509.oid import ExtendedKeyUsageOID

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_end_to_end import absent
from activation_runtime_integration import change_db
from administrator_login_acceptance import Fixture, audit_failure
from backend.device_management_worker import enrollment_digest
from controller_tls import controller_context
from device_management_smoke import device_call, run
from role_administration_smoke import permission_denied
from subscription_management_api_acceptance import wait_for_clock


class Contract:
    def __init__(self, fixture, port, origin, certificates):
        self.f, self.port, self.origin, self.certificates = fixture, port, origin, certificates
        claims = jwt.decode(fixture.token, options={"verify_signature": False})
        self.org = fixture.org
        self.binding = (fixture.org, int(claims["sid"]), fixture.subject.user_id, claims["exp"])
        self.secrets = []

    def row(self, query, *args):
        return self.f.observer.execute(query, args).fetchone()

    def mutate(self, path, status=200, **fields):
        return self.f.call(path, status, request_id=str(uuid4()), **fields)

    def register(self, point, kind="TERMINAL"):
        return self.mutate("devices/register", 201, access_point_id=point, device_type=kind, name="Acceptance fixture")

    def authorize(self, row, fingerprint):
        grant = self.mutate("devices/authorize-enrollment", 201, device_id=row["device_id"],
                            expected_revision=row["revision"], fingerprint=fingerprint)
        self.secrets.append(grant["enrollment_secret"])
        return grant

    def device(self, context, operation, status, payload=None):
        return device_call(self.f, self.origin, context, operation, status, {} if payload is None else payload)

    def setup(self, point, kind="TERMINAL"):
        row = self.register(point, kind)
        context, fingerprint = self.certificates.client(self.org, row["device_id"])
        grant = self.authorize(row, fingerprint)
        payload = {"enrollment_secret": grant["enrollment_secret"]}
        args = (self.org, row["device_id"], bytes.fromhex(fingerprint), datetime.now(timezone.utc)+timedelta(minutes=2),
                enrollment_digest(grant["enrollment_secret"]))
        return row["device_id"], context, grant["revision"], payload, args

    def handoff(self, leader, stage, follower, follower_role, staged_result):
        with ThreadPoolExecutor(max_workers=1) as pool:
            require(stage() == staged_result, "Race leader failed to stage")
            result = pool.submit(follower)
            try:
                deadline = time.monotonic()+3
                while not self.row("""SELECT EXISTS (SELECT FROM pg_stat_activity WHERE application_name=%s
                    AND wait_event='advisory' AND %s=ANY(pg_blocking_pids(pid))) AS waiting""",
                    f"runtime_{follower_role}_441", leader.info.backend_pid)["waiting"]:
                    require(time.monotonic()<deadline, "Race follower did not reach the leader's tenant advisory lock")
                    time.sleep(.02)
                leader.commit()
            finally:
                leader.rollback()
            return result.result(timeout=8)


def validation(c, point, other_point):
    f = c.f
    sample = c.register(point)
    did = sample["device_id"]
    for route, body in (
        ("list", {"after": -1}), ("list", {"after": 2**63}), ("list", {"device_type": "OTHER"}),
        ("list", {"lifecycle": "ACTIVE"}), ("list", {"access_point_id": str(point)}),
        ("update", {"device_id": did, "expected_revision": True, "request_id": str(uuid4()), "name": "Fixture",
                    "serial_number": None, "firmware_version": None}),
        ("register", {"access_point_id": point, "device_type": "TERMINAL", "request_id": str(uuid4()), "name": " "}),
        ("authorize-enrollment", {"device_id": did, "expected_revision": 1, "request_id": str(uuid4()), "fingerprint": "g"*64}),
    ):
        f.call("devices/" + route, 422, **body)
    f.observer.execute("""INSERT INTO faceaccess.device(organization_id,access_point_id,device_type,name)
        SELECT %s,%s,'TERMINAL','Synthetic' FROM generate_series(1,50)""", (c.org, point))
    c.register(point, "OBSTACLE_SENSOR")
    c.register(other_point)
    filters = {"access_point_id": point, "device_type": "TERMINAL", "lifecycle": "PENDING"}
    first = f.call("devices/list", **filters)
    second = f.call("devices/list", **filters, after=first["next_after"])
    ids = [item["device_id"] for item in first["items"] + second["items"]]
    require(len(first["items"]) == 50 and len(second["items"]) == 1 and second["next_after"] is None
            and ids == sorted(set(ids)), "Device pagination skipped, repeated or misfiltered rows")
    require(all(item["access_point_id"] == point and item["device_type"] == "TERMINAL"
                and item["lifecycle"] == "PENDING" and "fingerprint" not in item for item in first["items"]),
            "List projection or filter differed")
    for field, value in (("organization_id", f.foreign.organization_id), ("access_point_id", other_point), ("device_type", "CAMERA")):
        try:
            f.observer.execute(f"UPDATE faceaccess.device SET {field}=%s WHERE organization_id=%s AND device_id=%s",
                               (value, c.org, did))
        except psycopg.errors.CheckViolation as error:
            require(error.diag.constraint_name == "immutable_identity", "Failed for an unrelated constraint")
        else:
            raise AssertionError("Device identity mutation succeeded")
    for role, allowed in (("device_admin", ["admin_device_change", "admin_device_read"]),
                          ("device_identity", ["enroll_device", "verify_device"])):
        login = SERVICE_LOGINS[role]
        with connect(c.port, login, "device_acceptance_privileges") as conn:
            granted = conn.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid
                WHERE n.nspname='faceaccess_api' AND has_function_privilege(current_user,p.oid,'EXECUTE')
                ORDER BY p.proname""").fetchall()
            require([entry["proname"] for entry in granted] == allowed, "Unexpected routine grants")
        permission_denied(c.port, role, "SELECT faceaccess.set_tenant_context(1)")
        permission_denied(c.port, role, "SELECT secret_hash FROM faceaccess.user_credential")
    wrong_cert, fingerprint = c.certificates.client(f.foreign.organization_id, did)
    grant = c.authorize(sample, fingerprint)
    c.device(wrong_cert, "enroll", 403, {"enrollment_secret": grant["enrollment_secret"]})
    print("51.2 passed: strict models, filtered pagination, immutable identity, tenant boundaries and exact service grants", flush=True)


def transport_and_expiry(c, point):
    f = c.f
    did, context, revision, payload, _ = c.setup(point)
    for properties in ({"trusted": False}, {"expired": True}, {"purpose": ExtendedKeyUsageOID.SERVER_AUTH}):
        rejected, _ = c.certificates.client(c.org, did, **properties)
        try:
            c.device(rejected, "identity", 403)
        except (URLError, OSError):
            pass
        else:
            raise AssertionError("Untrusted, expired or wrong-purpose client leaf completed TLS")

    for names in (["urn:faceaccess:device:bad"], [f"urn:faceaccess:device:{c.org}:{did}", "urn:other"]):
        malformed, _ = c.certificates.client(c.org, did, names=names)
        c.device(malformed, "enroll", 403, payload)
    c.device(context, "identity", 422, {"organization": c.org})
    c.device(context, "enroll", 422, {**payload, "device_id": did})
    c.device(context, "enroll", 422, {"enrollment_secret": "A"*42+"B"})
    expiry = c.row("""UPDATE faceaccess_auth_internal.device_enrollment SET expires_at=clock_timestamp()+interval '3 seconds'
        WHERE organization_id=%s AND device_id=%s AND state='OPEN' RETURNING expires_at""", c.org, did)["expires_at"]

    def hold_through_deadline():
        require(c.row("SELECT clock_timestamp()<%s AS open", expiry)["open"], "Grant expired before observed wait")
        wait_for_clock(f.observer, expiry)

    Fixture(c.port, f.observer, None).race(c.org, lambda: c.device(context, "enroll", 403, payload),
        before_release=hold_through_deadline, application_pattern="runtime_device_identity_%")
    require(f.call("devices/get", device_id=did)["revision"] == revision, "Expired enrollment committed")
    print("51.2 passed: chain, expiry, client purpose, SAN and strict body checks plus expiry across a real lock wait", flush=True)


def command(c, point, controller, kind, *, state="PENDING"):
    return c.row("""INSERT INTO faceaccess.gate_command(organization_id,access_point_id,device_id,command_id,
        command_type,source,status,requested_by,reason_code,expires_at,acknowledged_at)
        VALUES(%s,%s,%s,%s,%s,'MANUAL',%s,%s,'SYNTHETIC',clock_timestamp()+interval '1 minute',
            CASE WHEN %s='ACKNOWLEDGED' THEN clock_timestamp() END) RETURNING gate_command_id""",
        c.org, point, controller, uuid4(), kind, state, c.binding[2], state)["gate_command_id"]


def controller_boot(c, point):
    row = c.register(point, "GATE_CONTROLLER")
    device = row["device_id"]
    certs = c.certificates
    _, fingerprint, paths = certs.client(c.org, device, include_paths=True)
    cert, key = paths
    other, _, different = certs.client(c.org, device, include_paths=True)
    for available, key_path in ((False, key), (None, key), (True, key+".absent"), (True, different[1])):
        try:
            controller_context(certs.server, cert, key_path, trusted_time=available)
        except (ValueError, OSError):
            continue
        raise AssertionError("Controller started without clock health or a matching key")

    target = urlsplit(c.origin)
    for trust, hostname in ((certs.ca_path, target.hostname), (certs.server, "invalid.example")):
        client = controller_context(trust, cert, key, trusted_time=True)
        with socket.create_connection((target.hostname, target.port), timeout=5) as raw:
            try:
                with client.wrap_socket(raw, server_hostname=hostname):
                    raise AssertionError("Controller trusted the wrong server")
            except ssl.SSLCertVerificationError:
                pass

    client = controller_context(certs.server, cert, key, trusted_time=True)
    grant = c.authorize(row, fingerprint)
    payload = {"enrollment_secret":grant["enrollment_secret"]}
    c.device(other, "enroll", 403, payload)
    c.device(client, "enroll", 204, payload)
    c.device(client, "enroll", 403, payload)
    c.device(other, "identity", 403)
    expected = dict(organization_id=c.org, device_id=device, access_point_id=point, device_type="GATE_CONTROLLER")
    require(c.device(client, "identity", 200) == expected, "Unexpected controller identity")
    # Toggle just the synthetic parent to test live eligibility after reconnect.
    for enabled in (False, True):
        c.f.observer.execute("UPDATE faceaccess.access_point SET is_active=%s WHERE organization_id=%s AND access_point_id=%s",
                             (enabled, c.org, point))
        fresh = controller_context(certs.server, cert, key, trusted_time=True)
        require(c.device(fresh, "identity", 200 if enabled else 403) == (expected if enabled else None),
                "Reconnect ignored current facility state")
    c.mutate("devices/retire", device_id=device, expected_revision=grant["revision"]+1)
    fresh = controller_context(certs.server, cert, key, trusted_time=True)
    c.device(fresh, "identity", 403)
    c.device(fresh, "enroll", 403, payload)
    require(c.row("""SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s
        AND target_id=%s AND action='device_enrollment_consumed'""",c.org,device)["n"] == 1,
        "Enrollment replay changed receipt count")
    require(not c.row("SELECT 1 FROM faceaccess.gate_command WHERE organization_id=%s AND device_id=%s",c.org,device),
            "Authentication issued a command")
    print("137 passed: server trust, hostname, time, key, enrollment, point and revoked reconnect",flush=True)


def concurrent_lifecycle(c, point):
    f = c.f
    did, context, revision, payload, args = c.setup(point, "GATE_CONTROLLER")
    sibling = c.register(point, "GATE_CONTROLLER")["device_id"]

    with connect(c.port, SERVICE_LOGINS["device_identity"], "accept512_enrollment_winner") as leader:
        c.handoff(leader, lambda: api(leader, "enroll_device", args),
                  lambda: c.device(context, "enroll", 403, payload), "device_identity",
                  {"enroll_device": {"enrolled": True}})
    should_cancel = command(c, point, did, "OPEN")
    preserve = {
        command(c, point, sibling, "OPEN"): "PENDING",
        command(c, point, did, "CLOSE"): "PENDING",
        command(c, point, did, "STOP"): "PENDING",
        command(c, point, did, "OPEN", state="ACKNOWLEDGED"): "ACKNOWLEDGED",
    }
    event = c.row("""INSERT INTO faceaccess.gate_event(organization_id,access_point_id,device_id,event_id,event_type,severity,occurred_at)
        VALUES(%s,%s,%s,%s,'EMERGENCY_EGRESS','INFO',clock_timestamp()) RETURNING gate_event_id""",
        c.org, point, did, uuid4())["gate_event_id"]
    target = urlsplit(c.origin)
    with closing(HTTPSConnection(target.hostname, target.port, context=context, timeout=8)) as tls:
        def live(expected):
            f.now[0] += 300
            tls.request("POST", "/device/identity", body=b"{}", headers={"Content-Type": "application/json"})
            response = tls.getresponse()
            data = json.loads(response.read())
            require(response.status == expected and response.headers["Cache-Control"] == "no-store", "Existing connection returned wrong identity status")
            return data

        require(live(200)["device_id"] == did, "Enrolled identity unavailable")
        connection = tls.sock
        require(connection.version() == "TLSv1.3" and not connection.session_reused, "Unexpected TLS session")
        with audit_failure(f.observer, "admin_device_retire"):
            c.mutate("devices/retire", 503, device_id=did, expected_revision=revision+1)
        require(c.row("SELECT status FROM faceaccess.gate_command WHERE gate_command_id=%s", should_cancel)["status"] == "PENDING",
                "Audit rollback left a cancelled manual command")
        c.mutate("devices/retire", device_id=did, expected_revision=revision+1)
        require(live(403) == {"status": "denied"} and tls.sock is connection, "Revocation required a new TLS connection")
    for command_id, state in {**preserve, should_cancel: "CANCELLED"}.items():
        require(c.row("SELECT status FROM faceaccess.gate_command WHERE gate_command_id=%s", command_id)["status"] == state,
                "Controller-specific cancellation changed unrelated or acknowledged work")
    require(c.row("SELECT device_id FROM faceaccess.gate_event WHERE gate_event_id=%s", event)["device_id"] == did,
            "Independent egress history was lost")
    require(c.row("""SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND target_id=%s
        AND action='device_enrollment_consumed'""", c.org, did)["n"] == 1, "Duplicate enrollment receipt")

    did, context, revision, payload, _ = c.setup(point)
    with connect(c.port, SERVICE_LOGINS["device_admin"], "accept512_retirement_winner") as leader:
        def retire():
            row = api(leader, "admin_device_change",
                      (*c.binding, "retire", uuid4(), did, revision, None, None, None, None, None, None, None))
            return row["admin_device_change"]["lifecycle"]

        c.handoff(leader, retire, lambda: c.device(context, "enroll", 403, payload), "device_identity", "RETIRED")
    require(c.row("""SELECT state,digest FROM faceaccess_auth_internal.device_enrollment
        WHERE organization_id=%s AND device_id=%s""", c.org, did) == {"state": "CANCELLED", "digest": None},
        "Retirement winner left an enrollable grant")

    did, _, revision, _, args = c.setup(point)
    with connect(c.port, SERVICE_LOGINS["device_identity"], "accept512_before_retirement") as leader:
        c.handoff(leader, lambda: api(leader, "enroll_device", args),
                  lambda: c.mutate("devices/retire", 403, device_id=did, expected_revision=revision),
                  "device_admin", {"enroll_device": {"enrolled": True}})
    require(f.call("devices/get", device_id=did)["lifecycle"] == "ENROLLED", "Stale retirement overrode a committed enrollment")
    print("51.2 passed: competing commits, exactly one enrollment, existing TLS revocation, controller cancellation and preserved egress", flush=True)


def failures(c, point, admin, pg_bin):
    f = c.f
    did, context, _, payload, _ = c.setup(point)
    request = str(uuid4())
    body = dict(access_point_id=point, device_type="CAMERA", name="Outage fixture", request_id=request)

    def outage():
        c.device(context, "enroll", 503, payload)
        f.call("devices/register", 503, **body)

    change_db(c.port, admin, pg_bin, f.directory, outage)
    f.observer = f.stack.enter_context(connect(c.port, admin, "accept512_reconnected", autocommit=True))
    require(f.call("devices/get", device_id=did)["lifecycle"] == "PENDING", "Database outage partially enrolled device")
    require(c.row("SELECT count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND request_id=%s", c.org, request)["n"] == 0,
            "Database outage left a success receipt")
    f.call("devices/register", 201, **body)
    c.device(context, "enroll", 204, payload)
    c.device(context, "identity", 200)

    f.call("probe", 204)
    for path in ("roles/list", "users/list", "facilities/access-points/list", "access-plans/list", "access-permissions/list"):
        f.call(path)

    def revoke_capability():
        f.observer.execute("""DELETE FROM faceaccess.role_capability WHERE organization_id=%s
            AND role_id=%s AND capability_code='manage_devices'""", (c.org, f.roles["Administrator"]))

    Fixture(c.port, f.observer, None).race(c.org, lambda: f.call("devices/list", 403),
        before_release=revoke_capability, application_pattern="runtime_device_admin_%")
    require(c.row("SELECT revoked_at FROM faceaccess.auth_session WHERE organization_id=%s AND session_id=%s",
                  *c.binding[:2])["revoked_at"] is not None, "Capability revocation left live admin session")
    f.device_identity_channel.close()
    c.device(context, "identity", 503)
    f.device_admin_channel.close()
    f.call("devices/list", 503)
    receipts = f.observer.execute("SELECT action,metadata FROM faceaccess.audit_log WHERE organization_id=%s", (c.org,)).fetchall()
    absent((*c.secrets, f.phrase, f.token, f.phc, "BEGIN PRIVATE KEY"), json.dumps(receipts) +
           (f.root / "postgres.log").read_text(encoding="utf-8", errors="replace"))
    print("51.2 passed: database recovery, separate worker failures, live capability checks, redaction and Steps 44–50 compatibility", flush=True)


def acceptance(f, port, origin, certs, admin, pg_bin):
    c = Contract(f, port, origin, certs)
    site = c.mutate("facilities/locations/create", 201, name="Acceptance", address="Synthetic", time_zone="UTC")
    zone = c.mutate("facilities/zones/create", 201, name="Acceptance", location_id=site["location_id"], description=None)
    point, other = [c.mutate("facilities/access-points/create", 201, name=name, zone_id=zone["zone_id"],
                            type="GATE")["access_point_id"] for name in ("First", "Second")]
    validation(c, point, other)
    transport_and_expiry(c, point)
    controller_boot(c, point)
    concurrent_lifecycle(c, point)
    failures(c, point, admin, pg_bin)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], acceptance=lambda *fixture: acceptance(*fixture, sys.argv[2], sys.argv[3]))
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"51.2 assertion failed: {error}", file=sys.stderr)
        elif isinstance(error, psycopg.Error):
            print(f"51.2 database SQLSTATE {error.sqlstate} ({error.diag.constraint_name or 'no constraint'})", file=sys.stderr)
        else:
            print(f"51.2 failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
