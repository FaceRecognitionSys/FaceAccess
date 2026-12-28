"""Step 155. Synthetic loopback loads with real deadlines and no physical devices."""
import ctypes as ct
import json
from email import policy
from email.parser import BytesParser
import math
import multiprocessing as mp
import os
import sys
import time
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from threading import Event, Thread
from unittest.mock import patch

import cv2
import numpy
import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from activation_concurrency import SERVICE_LOGINS, api, connect, require
from activation_runtime_integration import worker_options
from backend.administrator_auth import AdminTokens
from backend.recognition_pipeline import RecognitionResult, isolated_recognition
from biometric_management_smoke import rows
from notification_provider_workflow_acceptance import NotificationFixture
from notification_delivery_acceptance import SMTPFixture
from recognition_consolidated import reference, subject
from recognition_pipeline_smoke import enroll_camera, insert_template
from tests.vision.synthetic_faces import challenge_frames
from user_management_api_smoke import api_fixture

clock = time.perf_counter


def report(name, **values):
    print("155", name, json.dumps(values, sort_keys=True), flush=True)


def summary(samples, elapsed):
    ordered = sorted(samples)
    result = dict(count=len(samples), seconds=round(elapsed, 3), per_second=round(len(samples)/elapsed, 3))
    if ordered:
        for rank in (50, 95, 100):
            result[f"p{rank}_ms"] = round(1000*ordered[math.ceil(rank*len(samples)/100)-1], 3)
    return result


class Memory(ct.Structure):
    _fields_ = [("cb", ct.c_uint32), ("faults", ct.c_uint32), ("peak", ct.c_size_t),
                ("rss", ct.c_size_t), ("rest", ct.c_size_t * 6)]


def usage(pid):
    kernel = ct.windll.kernel32
    kernel.OpenProcess.restype = ct.c_void_p
    raw = kernel.OpenProcess(0x0410, False, pid)
    if not raw:
        return None
    handle = ct.c_void_p(raw)
    try:
        times = [ct.c_ulonglong() for _ in range(4)]
        memory = Memory()
        memory.cb = ct.sizeof(memory)
        if kernel.GetProcessTimes(handle, *(ct.byref(t) for t in times)) and ct.windll.psapi.GetProcessMemoryInfo(
                handle, ct.byref(memory), memory.cb):
            return (times[2].value+times[3].value)/1e7, memory.rss
    finally:
        kernel.CloseHandle(handle)


@contextmanager
def monitor(port, admin, name):
    # Sample the test interpreter, spawned children and the disposable database's client backends.
    stop = Event()
    samples, cpu, errors = [], Counter(), []
    previous = {}
    with connect(port, admin, "load_monitor", autocommit=True) as db:
        def sample():
            stats = db.execute("""SELECT array_agg(pid) AS pids, count(*) FILTER(WHERE wait_event_type='Lock') AS waits,
                (SELECT count(*) FROM faceaccess.notification WHERE status IN ('PENDING','PROCESSING','RETRY')) AS backlog
                FROM pg_stat_activity WHERE datname=current_database()""").fetchone()
            pids = {os.getpid(), *(p.pid for p in mp.active_children()), *stats["pids"]}
            current = {pid: reading for pid in pids if (reading := usage(pid)) is not None}
            require(os.getpid() in current, "Process counters unavailable")
            for pid, (seconds, _) in current.items():
                cpu[pid] += max(0, seconds-previous.get(pid, seconds))
                previous[pid] = seconds
            samples.append((round(sum(item[1] for item in current.values())/2**20, 1), len(stats["pids"]),
                            stats["waits"], stats["backlog"], len(current)))

        def poll():
            try:
                while not stop.wait(.25):
                    sample()
            except Exception as error:
                errors.append(error)

        sample()
        started = clock()
        thread = Thread(target=poll)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()
            sample()
            duration = clock()-started
            report(name, samples=len(samples), first=samples[0], last=samples[-1],
                   maxima=list(map(max, zip(*samples))), cpu_seconds=round(sum(cpu.values()), 2),
                   cpu_cores=round(sum(cpu.values())/duration, 3))
            require(not errors, "Monitoring interrupted")


def seed(f, org):
    site = rows(f, """INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
        VALUES(%s,'Load','Synthetic','UTC',now()) RETURNING location_id""", org)[0]
    zone = rows(f, """INSERT INTO faceaccess.zone(organization_id,location_id,name,updated_at)
        VALUES(%s,%s,'Load',now()) RETURNING zone_id""", org, site["location_id"])[0]
    points = [row["access_point_id"] for row in rows(f, """INSERT INTO faceaccess.access_point(
        organization_id,zone_id,name,type,updated_at) SELECT %s,%s,'Gate '||i,'GATE',now()
        FROM generate_series(1,2) i RETURNING access_point_id""", org, zone["zone_id"])]
    f.observer.execute("""INSERT INTO faceaccess.access_log(organization_id,access_point_id,request_id,
        occurred_at,location_time_zone,result,authentication_method,liveness_result,reason_code)
        SELECT %s,CASE WHEN i%%2=0 THEN %s ELSE %s END,gen_random_uuid(),'2026-03-10 12:00:00+00',
        'UTC','DENIED','PASSWORD','NOT_APPLICABLE','NO_EFFECTIVE_PERMISSION' FROM generate_series(1,51) i""",
        (org, *points))
    return sorted(points)


HISTORY = "access-history/list"
STATS = "access-statistics/summary"
DATES = dict(from_at="2026-03-10T00:00:00+00:00", to_at="2026-03-11T00:00:00+00:00")


def https(port, admin, admission, clients):
    with api_fixture(port, admin, history=True, statistics=True, second_login=True, admission=admission) as f:
        a, b = f.org, f.foreign.organization_id
        points = {org: seed(f, org) for org in (a, b)}
        tokens = {a: f.token, b: f.call("login", organization=b, bearer=None, username="admin", password=f.phrase,
                                        code=f.second_otp.now())["access_token"]}
        def read(i):
            org = (a, b)[i % 2]
            path = HISTORY if i % 4 < 2 else STATS
            query = DATES if path == HISTORY else dict(from_date="2026-03-10", to_date="2026-03-11",
                                                        time_zone="UTC", breakdown="access_point")
            start = clock()
            data, _ = f.request(path, dict(organization=org, **query), token=tokens[org], status=200)
            duration = clock()-start
            if path == HISTORY:
                require(len(data["items"]) == 50 and data["next_cursor"]
                        and {r["access_point_id"] for r in data["items"]} == set(points[org])
                        and all(r["result"] == "DENIED" for r in data["items"]), "History mismatch")
            else:
                require(data["totals"] == dict(granted=0, denied=51, total=51)
                        and {r["access_point_id"]: r["total"] for r in data["breakdown"]["items"]}
                        == dict(zip(points[org], (25, 26))), "Statistics mismatch")
            return path, duration

        with monitor(port, admin, f"api{clients}"), ThreadPoolExecutor(clients) as pool:
            started = clock()
            requests = [pool.submit(read, i) for i in range(16)]
            values, failures = [], []
            for future in requests:
                try:
                    values.append(future.result())
                except Exception as error:
                    failures.append(str(error) if isinstance(error, AssertionError) else type(error).__name__)
            elapsed = clock()-started
            for path in (HISTORY, STATS):
                report(f"clients{clients} " + path, **summary([v for p,v in values if p == path], elapsed))
            report(f"clients{clients}", failures=failures, **summary([v for _,v in values], elapsed))
            require(len(values) == 16, "Unexpected failed HTTPS requests")
            if clients == 4:
                check_contention(f, port, admin, pool, b, tokens[b])
                read(0)
        for org in (a, b):
            receipts = rows(f, """SELECT action,count(*) AS n FROM faceaccess.audit_log WHERE organization_id=%s AND
                action IN ('admin_access_history_read','admin_access_statistics_read') GROUP BY action""", org)
            require({r["action"]: r["n"] for r in receipts} == dict(admin_access_history_read=4+int(clients == 4),
                    admin_access_statistics_read=4), "Read receipt mismatch")
        report("admissions", clients=clients, reservations=len(admission._requests))
        require(0 < len(admission._requests) <= 30 and not admission._leases, "Leaked API admission")


def check_contention(f, port, admin, pool, other, token):
    binding = AdminTokens(f.clients["signing_key"]).validate("Bearer "+token, other, include_expiry=True)
    started = clock()
    with connect(port, admin, "load_blocker") as blocker:
        blocker.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (f.org,))
        future = pool.submit(f.request, HISTORY, dict(organization=f.org, **DATES), token=f.token, status=503)
        while not rows(f, """SELECT 1 FROM pg_stat_activity WHERE wait_event='advisory'
                AND %s=ANY(pg_blocking_pids(pid))""", blocker.info.backend_pid):
            require(clock()-started < 1, "No observed lock wait")
            time.sleep(.01)
        with connect(port, SERVICE_LOGINS["history_reader"], "load_sibling") as db:
            page = api(db, "admin_access_history", (other, *binding, datetime.fromisoformat(DATES["from_at"]),
                datetime.fromisoformat(DATES["to_at"]), None, None, None, None, None, None))["admin_access_history"]
            require(len(page["items"]) == 50 and not future.done(), "Sibling reader blocked")
        require(future.result(timeout=5)[0] == {"status": "denied"}, "Timeout disclosure")
        report("lock timeout", ms=round((clock()-started)*1000, 2))


class OneRetry(SMTPFixture):
    def delivery_result(self, sender, recipient):
        if self.server.reject:
            self.server.reject = False
            return 451
        self.server.accepted.append((recipient, BytesParser(policy=policy.default).parsebytes(self.server.received[-1])["Message-ID"]))
        return 250


def password_control(f, port, point):
    from types import SimpleNamespace
    from access_control_acceptance import direct, enrollment, password_result, start_terminal, enroll_terminal
    from administrator_login_smoke import start_worker
    from backend.activation_runtime import PrivateClient

    user, password, _ = enrollment(f, port)
    worker, _ = start_worker(f.stack, port, "access_decision", f.limiter)
    certs, origin, *_ = start_terminal(f, port, access_decision=PrivateClient(worker))
    zone = rows(f, "SELECT zone_id FROM faceaccess.access_point WHERE access_point_id=%s", point)[0]["zone_id"]
    scenario = SimpleNamespace(f=f, uid=user["user_id"], zone=zone, password=password, origin=origin,
                               terminal=enroll_terminal(f, certs, origin, point))
    direct(scenario)
    return lambda: password_result(scenario, "GRANTED")


def delivery(fixtures, authorize, intervals):
    start = clock()
    batches, latencies = [], []
    while clock()-start < 180:
        for n in fixtures:
            before = clock()
            processed = n.tick()
            intervals.append((before, clock()))
            require(0 <= processed <= 20, "Claim limit exceeded")
            batches.append(processed)
        if len(batches) == 2:
            start_auth = clock()
            authorize()
            report("password during retry", ms=round((clock()-start_auth)*1000, 3))
            require(rows(fixtures[0].f, """SELECT count(*) AS n FROM faceaccess.notification WHERE
                organization_id=%s AND status='RETRY' AND next_attempt_at>clock_timestamp()""",
                fixtures[0].f.org) == [{"n": 1}] and fixtures[1].wa.calls, "Missing real retry or independent delivery")
        if not any(batches[-2:]):
            if all(len(n.smtp.accepted) == len(n.wa.calls) == 25 for n in fixtures):
                break
            time.sleep(1)
    elapsed = clock()-start
    for i, n in enumerate(fixtures):
        jobs = rows(n.f, """SELECT status, attempt_count, channel, idempotency_key,
            extract(epoch FROM sent_at-created_at)::float8 AS elapsed FROM faceaccess.notification
            WHERE organization_id=%s""", n.f.org)
        latencies.extend(j["elapsed"] for j in jobs if j["elapsed"] is not None)
        report("queue", tenant=i, states=dict(Counter(j["status"] for j in jobs)),
               attempts=sum(j["attempt_count"] for j in jobs), accepted=[len(n.smtp.accepted),len(n.wa.calls)])
        require(len(jobs) == 50 and len({j["idempotency_key"] for j in jobs}) == 50 and
                all(j["status"] == "SENT" for j in jobs) and sum(j["attempt_count"] for j in jobs) == 51-i,
                "Queue did not reconcile")
        expected_mail = {f"<{j['idempotency_key']}@faceaccess.invalid>" for j in jobs if j["channel"] == "EMAIL"}
        require({item[1] for item in n.smtp.accepted} == expected_mail and
                [item[0] for item in n.smtp.accepted] == [f"<notify{i}@example.invalid>".encode()] * 25 and
                [msg["to"] for msg in n.wa.calls] == [f"1202555015{i}"]*25 and
                {msg["biz_opaque_callback_data"] for msg in n.wa.calls} ==
                {j["idempotency_key"] for j in jobs if j["channel"] == "WHATSAPP"}, "Wrong local recipient")
        require(all(j["elapsed"] >= 60 for j in jobs if j["attempt_count"] == 2), "Premature retry")
    report("delivery", batches=dict(Counter(batches)), **summary(latencies, elapsed))
    require(elapsed <= 180 and 20 in batches and len(latencies) == 100, "Delivery bound")


def paced(f, intervals, finish):
    started = clock()
    for _ in range(10):
        if finish.wait(3):
            break
        before = clock()
        data, _ = f.request(HISTORY, dict(organization=f.org, **DATES), token=f.token, status=200)
        intervals.append((before, clock()))
        require(len(data["items"]) == 50, "Concurrent history mismatch")
    report("paced reads", **summary([b-a for a, b in intervals], clock()-started))
    receipts = rows(f, """SELECT count(*) AS n FROM faceaccess.audit_log
        WHERE organization_id=%s AND action='admin_access_history_read'""", f.org)
    require(len(intervals) == receipts[0]["n"] == 10, "Incomplete mixed reads or receipt mismatch")


def overlap(spans, work):
    return sum(any(a < end and b > start for a,b in work) for start,end in spans)


def mixed(port, admin, limits):
    for role in ("recognition_reader", "terminal_verify", "terminal_proof", "terminal_evidence",
                 "terminal_setup", "access_decision"):
        SERVICE_LOGINS[role] = "fa_step43_" + role
    models = Path(os.environ["FACEACCESS_VISION_MODELS"])
    key, payload = AESGCM.generate_key(bit_length=256), reference(models)
    with ExitStack() as stack:
        fixtures = []
        for i, limit in enumerate(limits):
            f = stack.enter_context(api_fixture(port, admin, history=True, facilities=True, devices=True,
                                                 permissions=i == 1, admission=limit))
            point = seed(f, f.org)[0]
            n = NotificationFixture(f, port, point, smtp_fixture=OneRetry)
            n.smtp.reject, n.smtp.accepted = i == 0, []
            uid = n.configure(i, ("EMAIL","WHATSAPP"))
            if i:
                authorize = password_control(f, port, point)
            fixtures.append(n)
            n.recipient = uid
        f = fixtures[0].f
        user, consent = subject(f, port, "load-visitor")
        with f.observer.transaction():
            for _ in range(1000):
                insert_template(f, key, user["user_id"], consent, payload)
        camera = enroll_camera(f, lifetime=timedelta(days=1))
        options = worker_options(port, "recognition_reader", "load155")
        start = clock()
        with patch.dict(os.environ):
            os.environ.pop("PGPASSFILE", None)
            pipeline = stack.enter_context(isolated_recognition(models, challenge_frames(), db_options=options,
                                      keys={(f.org, "recognition-fixture"): key}))
        startup = clock()-start
        snapshot = pipeline._reader.call
        sizes = []
        def observe(operation, *args, **kwargs):
            value = snapshot(operation, *args, **kwargs)
            if operation == "snapshot" and value is not None:
                sizes.append(len(value.get("templates", [])))
            return value
        pipeline._reader.call = observe
        expected = RecognitionResult("MATCH", (f.org, user["user_id"]))
        first = clock()
        warmups = [pipeline.recognize(camera)]
        report("first", ms=round((clock()-first)*1000, 3), outcome=warmups[0].outcome)
        warmups.extend(pipeline.recognize(camera) for _ in range(9))
        report("startup", cold_ms=round(startup*1000, 3), warmups=dict(Counter(v.outcome for v in warmups)),
               warm_seconds=round(clock()-first, 3))
        spans, ticks, reads, results = [], [], [], []
        finish = Event()
        with ThreadPoolExecutor(3) as pool:
            # Observe actual ownership before challenging the non-queueing slot.
            from backend.recognition_pipeline import _RECOGNITION_SLOT
            active = pool.submit(pipeline.recognize, camera)
            until = clock()+2
            while not _RECOGNITION_SLOT.locked():
                require(clock() < until, "Missing admission overlap")
                time.sleep(.001)
            before = clock()
            busy = pipeline.recognize(camera)
            report("overload", outcome=busy.outcome, ms=round((clock()-before)*1000, 3))
            require(not active.done(), "Overload result was queued")
            require(busy == RecognitionResult("BUSY") and active.result() == expected, "Admission control")
            for n in fixtures:
                for _ in range(25):
                    n.source(n.recipient)
            for n in fixtures:
                require(n.generate() == {"inserted": 50}, "Unexpected job count")
            with monitor(port, admin, "mixed"):
                delivering = pool.submit(delivery, fixtures, authorize, ticks)
                reading = pool.submit(paced, f, reads, finish)
                started = clock()
                for index in range(100):
                    before = clock()
                    result = pipeline.recognize(camera)
                    spans.append((before, clock()))
                    results.append(result)
                    if result != expected or spans[-1][1]-before >= 2:
                        report("miss", index=index+1, outcome=result.outcome, ms=round(1000*(spans[-1][1]-before), 3))
                    if (index+1)%20 == 0:
                        report("timed", progress=index+1)
                elapsed = clock()-started
                finish.set()
                durations = [b-a for a, b in spans]
                report("recognition", correct=sum(v == expected for v in results), outcomes=dict(Counter(v.outcome for v in results)),
                       over_target=sum(x>=2 for x in durations), timeouts=sum(x>=5 for x in durations),
                       read_overlap=overlap(spans,reads), delivery_overlap=overlap(spans,ticks),
                       **summary(durations,elapsed))
                for task in (reading, delivering):
                    if task.exception() is not None:
                        report("background failure", error=type(task.exception()).__name__)
                reading.result()
                delivering.result()
                report("mixed admissions", counts=[len(limit._requests) for limit in limits], snapshots=dict(Counter(sizes)))
                require(all(0 < len(limit._requests) <= 30 and not limit._leases for limit in limits),
                        "Leaked mixed admission")
                require(sizes == [1000]*111, "Candidate count changed")
                require(not rows(f, "SELECT 1 FROM faceaccess.gate_command"), "Unexpected command")
                require(all(v == expected for v in warmups+results) and sorted(durations)[94] < 2
                        and max(durations) < 5 and overlap(spans,reads) and overlap(spans,ticks),
                        "Recognition outcome, overlap or latency missed")


def run(port, admin, limits):
    cv2.setNumThreads(1)
    report("versions", python=sys.version.split()[0], cv=cv2.__version__, numpy=numpy.__version__,
           psycopg=psycopg.__version__, threads=cv2.getNumThreads())
    failures = []
    for name, function in (("one", lambda: https(port, admin, limits[0], 1)),
                           ("four", lambda: https(port, admin, limits[1], 4)),
                           ("mixed", lambda: mixed(port, admin, limits[2:]))):
        try:
            function()
        except Exception as error:
            traceback.print_tb(error.__traceback__)
            report("failure", phase=name, error=type(error).__name__,
                   check=str(error) if isinstance(error, AssertionError) else "fixture")
            failures.append(name)
    require(not mp.active_children(), "Load processes survived cleanup")
    with connect(port, admin, "load_teardown") as db:
        remaining = db.execute("""SELECT count(*) AS n FROM pg_stat_activity WHERE datname=current_database()
            AND pid<>pg_backend_pid() AND backend_type='client backend'""").fetchone()["n"]
        report("cleanup", other_clients=remaining, children=len(mp.active_children()))
        require(not remaining, "Client sessions survived cleanup")
    require(not failures, "Load phases failed " + ",".join(failures))
    print("155 passed: HTTPS, contention, synthetic recognition, local delivery and cleanup", flush=True)
