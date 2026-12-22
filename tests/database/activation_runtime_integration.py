"""Step 43.7b isolated providers, processes, KDF measurement and restart checks."""
import base64
import concurrent.futures
import ctypes
from ctypes import wintypes
import multiprocessing as mp
import os
import secrets
import statistics
import subprocess
import sys
import time
import traceback
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Event, Thread
from unittest.mock import patch
from uuid import UUID, uuid4

import pyotp
from argon2.low_level import Type, hash_secret
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import SERVICE_LOGINS, api, connect, require, verify_target_environment
from activation_integration import TestIdentity

from backend.activation_crypto import (
    VerificationUnavailable, create_password_hash, open_factor, seal_factor, token_digest, totp_counter, verify_password,
)
from backend.activation_runtime import (
    PrivateClient, RemoteAdmission, RemoteCustody, SharedAdmission, TrustedClock, custody_provider, serve,
)
from backend.activation_workers import run_activation_worker
from backend.activation_handoff import ApprovalRequest
from backend.initial_admin_activation import ApprovedSubject


class ProcessAuthority(TestIdentity):
    def __init__(self, subjects, recipient):
        super().__init__()
        self.evidence = {subject.evidence: subject for subject in subjects}
        self.approvals = {subject.evidence: ApprovalRequest(subject.evidence, subject.proofing_operator,
                                                             subject.approving_operator) for subject in subjects}
        self.recipient = recipient

    def verify(self, purpose, evidence):
        if purpose != "activation_issue" or self.approvals.get(evidence.appointment) != evidence:
            raise VerificationUnavailable("Scoped provider evidence denied")
        del self.approvals[evidence.appointment]
        return self.evidence[evidence.appointment]

    def deliver(self, subject, flow, challenge):
        self.recipient.send_bytes(challenge.encode("ascii"))


class ClockSource:
    def __init__(self):
        self.offset = 0
        self.pause = False
        self.entered = Event()
        self.resume = Event()

    def __call__(self):
        if self.pause:
            self.entered.set()
            if not self.resume.wait(5):
                raise TimeoutError
        return time.time() + self.offset


def denied(action):
    try:
        action()
    except VerificationUnavailable:
        return
    raise AssertionError("Expected scoped local operation denial")


def admission_and_clock_checks():
    now = [1000.0]
    limiter = SharedAdmission(monotonic=lambda: now[0])
    p = limiter.bind("password", "first")
    q = limiter.bind("password", "second")
    r = limiter.bind("password", "third")
    enrollment = limiter.bind("enrollment", "enrollment")
    args = {"stage": "password", "source": "127.0.0.1", "organization": 1}
    require(not p("reserve", **args), "Cold coordinator admitted before conservative window elapsed")
    now[0] += 300
    require(not p("reserve", **dict(args, source="spoofed-header")), "Untrusted source syntax admitted")
    require(not p("reserve", **dict(args, stage="totp_setup")), "Wrong role acquired worker slot")
    require(p("reserve", **args) and q("reserve", **args) and not r("reserve", **args),
            "Global KDF concurrency ceiling not enforced")
    require(not enrollment("reserve", **dict(args, stage="initial_enrollment")), "Enrollment exceeded shared KDF capacity")
    limiter.worker_exited("first")
    require(r("reserve", **args), "Confirmed dead worker's slot did not release")
    q("release")
    r("release")
    for _ in range(27):
        require(p("reserve", **args), "Source budget rejected early")
        p("release")
    require(not r("reserve", **dict(args, organization=2)), "Source budget did not follow source across workers/tenants")
    now[0] += 300
    for count in range(300):
        data = dict(args, source=f"192.0.2.{count % 220 + 1}", organization=count // 100 + 1)
        require(p("reserve", **data), "Available tenant/global budget denied")
        p("release")
        if count % 100 == 99:
            require(not q("reserve", **dict(data, source="198.51.100.1")), "Shared tenant budget exceeded")
    require(not q("reserve", **dict(args, organization=10)), "Global rate budget exceeded")
    now[0] += 60
    require(not q("reserve", **dict(args, organization=10)), "Global rate budget reset too early")
    now[0] += 240
    require(q("reserve", **args), "Shared budget did not recover after full window")
    q("release")
    service, isolated = mp.Pipe()
    service.close()
    try:
        with RemoteAdmission(PrivateClient(isolated)).reserve("password", "127.0.0.1", 1) as admitted:
            require(not admitted, "Broken coordinator channel defaulted to admission")
    finally:
        isolated.close()

    wall, steady, reference = [100.0], [1.0], [100.0]
    clock = TrustedClock(lambda: reference[0], wall=lambda: wall[0], monotonic=lambda: steady[0])
    require(clock(), "Trusted local time denied")
    reference[0] += 6
    require(not clock(), "Worker accepted excessive reference skew")
    reference[0] -= 6
    wall[0] -= 1
    require(not clock(), "Worker accepted backwards wall time")
    wall[0] += 1
    require(not clock(), "Rollback latch reset without restart")
    print("43.7b passed: shared source/tenant/global limits, two KDF slots, cold start and rollback latch", flush=True)


def otp_and_phc_checks(phc, password):
    seed = secrets.token_bytes(20)
    codegen = pyotp.TOTP(base64.b32encode(seed).decode())
    counter = 20000000
    # Avoid accidental six-digit equality between distinct randomized counters in this fixture.
    while len({codegen.generate_otp(i) for i in (counter - 2, counter - 1, counter, counter + 1)}) != 4:
        counter += 4
    for n in (counter - 2, counter - 1, counter, counter + 1):
        expected = n if n in (counter - 1, counter) else None
        require(totp_counter(seed, codegen.generate_otp(n), counter * 30) == expected, "TOTP window mismatch")
    with patch.object(pyotp.TOTP, "generate_otp", return_value="123456"):
        require(totp_counter(seed, "123456", counter * 30) is None, "Ambiguous code accepted")
    for invalid in (phc + "=", phc.replace("m=65536", "m=8192"), phc.replace("t=3", "t=99"),
                    phc.replace("p=1", "p=9"), phc.replace("argon2id", "argon2i")):
        denied(lambda: verify_password(invalid, password, "UTF8_NFC_V1"))
    try:
        verify_password(phc, "x" * 129, "UTF8_NFC_V1")
    except ValueError:
        pass
    else:
        raise AssertionError("Oversized password accepted")
    print("43.7b passed: canonical/cost/input guards and previous/current/future/old/ambiguous OTP cases", flush=True)


@contextmanager
def process(target, args, kwargs=None):
    child = mp.get_context("spawn").Process(target=target, args=args, kwargs=kwargs or {})
    # Do not inherit the harness-wide credential file reference into worker processes.
    passfile = os.environ.pop("PGPASSFILE", None)
    try:
        child.start()
    finally:
        if passfile is not None:
            os.environ["PGPASSFILE"] = passfile
    try:
        yield child
    finally:
        child.join(0.2)
        if child.is_alive():
            child.terminate()
            child.join(5)
        require(not child.is_alive(), "Isolated process failed to stop")
        child.close()


@contextmanager
def custody(key):
    parent, child = mp.Pipe()
    with process(custody_provider, (child, key)) as service:
        child.close()
        try:
            yield parent, service
        finally:
            parent.close()


def worker_options(port, role, suffix):
    login = SERVICE_LOGINS["authentication" if role == "enrollment" else role]
    line = next(row for row in Path(os.environ["PGPASSFILE"]).read_text().splitlines()
                if row.startswith(f"127.0.0.1:{port}:faceaccess_role_test:{login}:"))
    return dict(host="127.0.0.1", port=port, dbname="faceaccess_role_test", user=login,
                password=line.split(":", 4)[4], application_name=f"runtime_{role}_{suffix}", connect_timeout=2)


class FixturePlatformClient:
    def __init__(self, browser, control):
        self.browser = browser
        self.control = control

    def call(self, operation, **values):
        client = self.browser if operation == "redeem" else self.control
        return client.call(operation, **values)


@contextmanager
def worker(port, role, limiter, suffix, *, authority=None, custody_channel=None, source="127.0.0.1", control_channel=None, raw=False, entry=run_activation_worker):
    fixture_control = None
    if role == "platform" and control_channel is None:
        fixture_control, control_channel = mp.Pipe()
    ingress, endpoint = mp.Pipe()
    coord, reservation = mp.Pipe()
    identity = f"{role}-{suffix}"
    server = Thread(target=serve, args=(coord, limiter.bind(role, identity)), daemon=True)
    server.start()
    with process(entry, (
        role, endpoint, reservation, custody_channel, worker_options(port, role, suffix),
    ), dict(source=source, authority=authority, control_channel=control_channel)) as child:
        endpoint.close()
        reservation.close()
        if custody_channel is not None:
            custody_channel.close()
        if control_channel is not None:
            control_channel.close()
        try:
            client = ingress if raw else PrivateClient(ingress)
            if fixture_control is not None:
                client = FixturePlatformClient(client, PrivateClient(fixture_control))
            yield client, child.pid
        finally:
            ingress.close()
            if fixture_control is not None:
                fixture_control.close()
            child.join(3)
            if child.is_alive():
                child.terminate()
                child.join(5)
            require(not child.is_alive(), "Worker did not exit before reservation release")
            limiter.worker_exited(identity)
            server.join(3)
            require(not server.is_alive(), "Worker admission endpoint did not close")


def provision(port, password_hash):
    prov, enroll = uuid4(), uuid4()
    with connect(port, SERVICE_LOGINS["provisioning"], "runtime_provision") as conn:
        row = api(conn, "provision_organization",
                  ("Runtime " + prov.hex, "runtime-" + prov.hex, "Synthetic", "Test", "Administrator", "admin", prov))
    org, user = row["organization_id"], row["administrator_user_id"]
    with connect(port, SERVICE_LOGINS["provisioning"], "runtime_approval") as conn:
        api(conn, "authorize_initial_admin_enrollment", (org, user, prov, enroll))
    with connect(port, SERVICE_LOGINS["authentication"], "runtime_enrollment") as conn:
        api(conn, "enroll_initial_admin_password", (org, user, prov, enroll, password_hash))
    return ApprovedSubject(org, user, prov, enroll, uuid4(), uuid4(), uuid4())


def start_flow(platform, mailbox, subject):
    flow = platform.call("issue", value={"appointment": str(subject.evidence),
                                         "proof": str(subject.proofing_operator),
                                         "approval": str(subject.approving_operator)})
    require(bool(flow) and mailbox.poll(5), "Platform did not deliver controlled challenge")
    challenge = mailbox.recv_bytes(64).decode("ascii")
    address = dict(org=subject.organization_id, flow=flow)
    result = platform.call("redeem", **address, value=challenge)
    require(result is not None, "Protected platform worker did not redeem")
    return dict(address, handle=result["token"])


def change_db(port, admin, bin_path, directory, during_outage):
    base = Path(directory).resolve()
    require(base.name == "data" and base.parent.name.startswith("faceaccess-pg-test-"),
            "Refusing to restart anything except the disposable test cluster")
    controller = str(Path(bin_path) / "pg_ctl.exe")
    options = ["-D", str(base), "-w", "-t", "25"]
    stopped = subprocess.run([controller, "stop", *options, "-m", "fast"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    require(stopped.returncode == 0, "Isolated database did not stop")
    try:
        during_outage()
    finally:
        started = subprocess.run(
            [controller, "start", *options, "-l", str(base.parent / "postgres.log"), "-o", f"-h 127.0.0.1 -p {port}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
        )
        require(started.returncode == 0, "Isolated database restart failed")
    with connect(port, admin, "runtime_restart_probe") as conn:
        actual = conn.execute("SELECT current_setting('data_directory') AS data").fetchone()["data"]
        require(Path(actual).resolve() == base, "Reconnected database was not the isolated target")


def process_usage(pid):
    class Memory(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (name, ctypes.c_size_t) for name in ("peak", "current", "quota_peak_paged", "quota_paged",
                                                "quota_peak_nonpaged", "quota_nonpaged", "pagefile", "peak_pagefile")
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Memory), wintypes.DWORD]
    handle = kernel.OpenProcess(0x0410, False, pid)
    require(bool(handle), "Could not observe isolated worker resource usage")
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        counters = Memory()
        counters.cb = ctypes.sizeof(counters)
        require(bool(kernel.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)))
                and bool(psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)),
                "Could not collect isolated process measurements")
        cpu_ms = sum((t.dwHighDateTime << 32) + t.dwLowDateTime for t in times[2:]) / 10000
        return cpu_ms, counters.peak / 2**20
    finally:
        kernel.CloseHandle(handle)

def measure(client, request, password):
    start = time.perf_counter()
    result = client.call("verify_password", **request, value=password)
    return result, (time.perf_counter() - start) * 1000


def custody_checks(key):
    with custody(key) as (endpoint, service):
        client = RemoteCustody(PrivateClient(endpoint))
        factor = uuid4()
        seed, envelope, ref = seal_factor(client, 7, 9, factor)
        require(len(seed) == 20 and envelope[:6] == bytes.fromhex("01010000003c")
                and open_factor(client, 7, 9, factor, envelope, ref) == seed, "Custody envelope is invalid")
        other, newer, _ = seal_factor(client, 7, 9, uuid4())
        require(seed != other and envelope[6:18] != newer[6:18] and envelope[54:] != newer[54:],
                "Seed, nonce or wrapping output repeated")
        # Independent cross-check of the canonical wrapped-key bytes and AAD.
        aad = b"FA_TOTP_V1" + bytes.fromhex("00000000000000070000000000000009") + factor.bytes + b"TOTP"
        dek = AESGCM(key).decrypt(envelope[54:66], envelope[66:], aad)
        require(AESGCM(dek).decrypt(envelope[6:18], envelope[18:54], aad) == seed, "Canonical factor AAD mismatch")
        denied(lambda: open_factor(client, 8, 9, factor, envelope, ref))
        denied(lambda: open_factor(client, 7, 8, factor, envelope, ref))
        denied(lambda: open_factor(client, 7, 9, uuid4(), envelope, ref))
        denied(lambda: open_factor(client, 7, 9, factor, envelope, "foreign-key-ref"))
        denied(lambda: open_factor(client, 7, 9, factor, envelope[:40] + bytes([envelope[40] ^ 1]) + envelope[41:], ref))
        service.terminate()
        service.join(5)
        denied(lambda: open_factor(client, 7, 9, factor, envelope, ref))
    print("43.7b passed: private custody process canonical envelope/AAD, scoped key reference, binding and outage", flush=True)


def flow_snapshot(port, admin, flow):
    with connect(port, admin, "runtime_snapshot") as conn:
        return conn.execute(
            "SELECT f.state,f.version,f.claim_id,f.close_reason,c.failed_attempts,u.is_active"
            " FROM faceaccess_auth_internal.initial_admin_activation_flow f"
            " JOIN faceaccess.user_credential c ON c.organization_id=f.organization_id AND c.credential_id=f.password_credential_id"
            " JOIN faceaccess.app_user u ON u.organization_id=f.organization_id AND u.user_id=f.user_id"
            " WHERE f.organization_id=%s AND f.flow_id=%s", (flow["org"], flow["flow"]),
        ).fetchone()


def verify_lock_boundary(port, admin, provider_clock, mfa, flow, seed):
    # Claim and locally verify the previous counter just before its real window expires.
    # Pause at the provider clock call after DB claim, then hold the actual tenant lock.
    deadline = time.monotonic() + 60
    while not 27.0 <= time.time() % 30 <= 27.7:
        require(time.monotonic() < deadline, "Could not reach OTP timing window")
        time.sleep(0.05)
    current = int(time.time()) // 30
    otp = pyotp.TOTP(seed)
    code = otp.generate_otp(current - 1)
    require(code != otp.generate_otp(current), "Randomized fixture hit ambiguous counter")
    provider_clock.pause = True
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            result = executor.submit(mfa.call, "verify_totp", **flow, value=code)
            require(provider_clock.entered.wait(3), "MFA claim did not reach clock")
            with connect(port, admin, "runtime_tenant_lock") as blocker:
                blocker.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (flow["org"],))
                provider_clock.resume.set()
                observed = False
                while int(time.time()) // 30 == current:
                    blocker.execute("SELECT pg_stat_clear_snapshot()")
                    row = blocker.execute(
                        "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name='runtime_mfa_primary'"
                        " AND wait_event='advisory') AS waiting"
                    ).fetchone()
                    observed |= row["waiting"]
                    time.sleep(0.02)
                require(observed, "No actual tenant-lock wait observed for genuine OTP result")
            require(result.result(timeout=8) is False, "Expired counter activated after lock wait")
    finally:
        provider_clock.pause = False
        provider_clock.resume.set()
    require(not flow_snapshot(port, admin, flow)["is_active"], "Expired counter activated original user")
    print("43.7b passed: real previous TOTP counter aged out during observed PostgreSQL advisory-lock wait", flush=True)


def run(port, admin, bin_path):
    verify_target_environment(port)
    require(admin.startswith("fa_test_"), "Unexpected cluster owner")
    with connect(port, admin, "runtime_observer") as conn:
        target = conn.execute("SELECT current_setting('server_version_num') AS version,"
                              "current_setting('data_directory') AS directory").fetchone()
    require(target["version"] == "170012" and "faceaccess-pg-test-" in target["directory"], "Unexpected test target")
    admission_and_clock_checks()
    password = "Synthetic " + secrets.token_urlsafe(24)
    default = create_password_hash(password)
    otp_and_phc_checks(default, password)
    maximum = hash_secret(password.encode(), secrets.token_bytes(16), 10, 262144, 8, 32, Type.ID).decode()
    subjects = [provision(port, verifier) for verifier in (default, maximum, maximum, default, default)]
    key = AESGCM.generate_key(bit_length=256)
    custody_checks(key)
    now = [time.monotonic()]
    reference = ClockSource()
    limiter = SharedAdmission(monotonic=lambda: now[0], reference=reference)
    now[0] += 300
    mailbox, delivery = mp.Pipe(duplex=False)
    authority = ProcessAuthority(subjects, delivery)
    with ExitStack() as stack:
        stack.callback(mailbox.close)
        stack.callback(delivery.close)
        platform, platform_pid = stack.enter_context(worker(port, "platform", limiter, "primary", authority=authority))
        mfa_endpoint, service = stack.enter_context(custody(key))
        mfa, mfa_pid = stack.enter_context(worker(port, "mfa", limiter, "primary", custody_channel=mfa_endpoint))
        normal, max_a, max_b, drift, outage = [start_flow(platform, mailbox, s) for s in subjects]
        with worker(port, "password", limiter, "primary") as (pw, pw_pid), worker(
            port, "password", limiter, "secondary",
        ) as (peer, peer_pid):
            require(len({platform_pid, mfa_pid, pw_pid, peer_pid}) == 4, "Workloads did not run separately")
            denied(lambda: platform.call("verify_password", **normal, value=password))
            denied(lambda: pw.call("unwrap", **normal, value=password))
            denied(lambda: mfa.call("verify_password", **normal, value=password))
            unknown = dict(normal, flow=str(uuid4()))
            _, _ = measure(pw, unknown, password)  # Real dummy verifier initialized within its reservation.
            dummy_ms = [measure(pw, unknown, password)[1] for _ in range(3)]
            wrong_ms = [measure(pw, normal, password + "wrong")[1] for _ in range(3)]
            require(flow_snapshot(port, admin, normal)["failed_attempts"] == 3, "Password failures not durable")
            cpu_before = [process_usage(pid)[0] for pid in (pw_pid, peer_pid)]
            with connect(port, admin, "runtime_kdf_observer", autocommit=True) as observer, concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                requests = [pool.submit(measure, client, flow, password) for client, flow in ((pw, max_a), (peer, max_b))]
                idle_during_kdf = False
                while not all(f.done() for f in requests):
                    rows = observer.execute(
                        "SELECT usename,state,xact_start FROM pg_stat_activity WHERE application_name LIKE 'runtime_password_%'"
                    ).fetchall()
                    claimed = observer.execute(
                        "SELECT count(*) AS total FROM faceaccess_auth_internal.initial_admin_activation_flow"
                        " WHERE flow_id=ANY(%s) AND claim_kind='PASSWORD'",
                        ([UUID(max_a["flow"]), UUID(max_b["flow"])],),
                    ).fetchone()["total"]
                    if (claimed == 2 and len(rows) == 2
                            and all(row["usename"] == SERVICE_LOGINS["password"] and row["state"] == "idle"
                                    and row["xact_start"] is None for row in rows)):
                        idle_during_kdf = True
                    time.sleep(0.01)
                results = [f.result() for f in requests]
            require(idle_during_kdf and all(result for result, _ in results), "Two maximum KDFs held database transactions or failed")
            print(f"43.7b KDF ms: dummy median {statistics.median(dummy_ms):.1f}; wrong target median "
                  f"{statistics.median(wrong_ms):.1f}; concurrent maximum {[round(ms, 1) for _, ms in results]}", flush=True)
            usage = [process_usage(pid) for pid in (pw_pid, peer_pid)]
            print(f"43.7b maximum KDF process CPU ms {[round(after[0] - before, 1) for after, before in zip(usage, cpu_before)]}; "
                  f"peak process working set MiB {[round(item[1], 1) for item in usage]}", flush=True)
            max_a["handle"], max_b["handle"] = (result["token"] for result, _ in results)
            drift["handle"] = pw.call("verify_password", **drift, value=password)["token"]
            outage["handle"] = pw.call("verify_password", **outage, value=password)["token"]

        # Restart the actual worker and database with a committed password claim.
        with connect(port, SERVICE_LOGINS["password"], "runtime_restart_claim") as conn:
            claim = api(conn, "claim_initial_admin_password", (normal["org"], normal["flow"],
                        token_digest(b"FA_ACT_HANDLE_V1", normal["org"], UUID(normal["flow"]), normal["handle"])))
        require(claim["code"] == "CLAIMED", "Missing restart claim")
        before = flow_snapshot(port, admin, normal)
        change_db(port, admin, bin_path, target["directory"],
                  lambda: denied(lambda: platform.call("status", org=normal["org"], flow=normal["flow"])))
        require(flow_snapshot(port, admin, normal) == before, "Database restart reset durable claim or counters")
        with worker(port, "password", limiter, "restarted") as (restarted, _):
            require(restarted.call("verify_password", **normal, value=password) is None, "Restart took over committed claim")
        print("43.7b passed: separate worker processes/pools, peer operation denial, worker/database restart preserves claim and counter", flush=True)

        seed = mfa.call("setup", **max_a)
        require(seed is not None, "MFA worker could not use scoped custody")
        verify_lock_boundary(port, admin, reference, mfa, max_a, seed)
        reference.offset = 6
        require(mfa.call("setup", **drift) is None and not flow_snapshot(port, admin, drift)["is_active"],
                "Drift permitted setup")
        reference.offset = 0
        seed = mfa.call("setup", **max_b)
        require(seed is not None, "Healthy clock failed to setup")
        otp = pyotp.TOTP(seed).now()
        require(mfa.call("verify_totp", **max_b, value=otp) is True, "Scoped MFA code did not activate")
        require(mfa.call("verify_totp", **max_b, value=otp) is False, "Isolated workload replayed TOTP")
        service.terminate()
        service.join(5)
        require(mfa.call("setup", **outage) is None and not flow_snapshot(port, admin, outage)["is_active"],
                "Custody outage opened factor enrollment")
        print("43.7b passed: clock drift, genuine activation, replay and scoped provider outage", flush=True)


if __name__ == "__main__":
    try:
        run(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except Exception as error:
        traceback.print_tb(error.__traceback__)
        if isinstance(error, AssertionError):
            print(f"43.7b assertion failed: {error}", file=sys.stderr)
        else:
            print(f"43.7b failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
