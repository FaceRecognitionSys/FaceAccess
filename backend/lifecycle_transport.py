"""Single-use local transport under a Windows job. No network endpoint from callers."""
import base64
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import time
from ctypes import wintypes
from dataclasses import asdict
from pathlib import Path
from uuid import UUID, uuid4
from datetime import datetime

from .lifecycle_authority import revision
from .lifecycle_platform import transaction
from .notification_templates import notification_variables, DEFAULT_LOCALE


class _Limits(ctypes.Structure):
    _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
                ("flags", wintypes.DWORD), ("minimum", ctypes.c_size_t), ("maximum", ctypes.c_size_t),
                ("active", wintypes.DWORD), ("affinity", ctypes.c_size_t),
                ("priority", wintypes.DWORD), ("schedule", wintypes.DWORD),
                ("io", ctypes.c_uint64 * 6), ("memory", ctypes.c_size_t * 4)]


def _name(incarnation):
    return "Local\\FaceAccess-" + UUID(str(incarnation)).hex


def _send(payload, deadline, supervisor, org, incarnation, attempt, job):
    """A child cannot see the payload until assigned. No breakaway or descendants."""
    if os.name != "nt":
        raise RuntimeError("Windows isolation required")
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateJobObjectW.restype = wintypes.HANDLE
    group = wintypes.HANDLE(api.CreateJobObjectW(None, ctypes.c_wchar_p(_name(incarnation))))
    if not group:
        raise OSError("Job unavailable")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        api.CloseHandle(group)
        raise OSError("Sender incarnation collision")
    try:
        limits = _Limits(flags=0x2000 | 0x8, active=1)  # kill on close, active process limit
        if not api.SetInformationJobObject(group, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise OSError("Job constraints unavailable")
        root = str(Path(__file__).resolve().parents[1])
        # Start the base interpreter directly. A Windows venv launcher can
        # spawn a second process before the job is attached.
        packages = str(Path(sys.prefix) / "Lib" / "site-packages")
        program = ("import sys; sys.path[:0]=sys.argv[1:3]; "
                   "from backend.lifecycle_transport import send_once; send_once()")
        env = {k: os.environ[k] for k in ("SystemRoot","SystemDrive","ProgramData","TEMP","TMP") if k in os.environ}
        data = json.dumps(dict(payload, deadline=deadline), allow_nan=False).encode("ascii")
        if len(data) > 8192:
            raise ValueError("Transport request too large")
        with subprocess.Popen([sys._base_executable, "-I", "-S", "-B", "-c", program, root, packages], env=env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW) as child:
            try:
                if not api.AssignProcessToJobObject(group, wintypes.HANDLE(child._handle)):
                    raise OSError("Sender isolation unavailable")
                if not supervisor.call("watch", org=org, incarnation=str(incarnation), attempt=str(attempt), job=job):
                    raise OSError("Missing independent observer")
                reply, _ = child.communicate(data, timeout=max(.001, deadline-time.monotonic()))
            except BaseException:
                child.kill()
                child.wait(timeout=2)
                raise
            if child.returncode or len(reply)>1024:
                return "UNKNOWN", None
            return tuple(json.loads(reply))
    finally:
        api.CloseHandle(group)


def send_once():
    """Read a single trusted supervisor request. Never log input or provider errors."""
    from .notification_delivery import LocalSMTP, LocalWhatsApp
    from http.client import HTTPConnection
    packet = json.loads(sys.stdin.buffer.read(8193))
    if packet.get("abort"):
        print(json.dumps(["RETRY",None]))
        return
    if time.monotonic() >= packet["deadline"]:
        print(json.dumps(["UNKNOWN",None]))
        return
    if "challenge" in packet:
        link = HTTPConnection("127.0.0.1", packet["port"], timeout=2)
        try:
            link.request("POST","/challenge",json.dumps(packet["challenge"]),
                         {"Authorization": "Bearer "+packet["token"]})
            ok = link.getresponse().status == 204
        finally:
            link.close()
        print(json.dumps(["ACCEPTED" if ok else "UNKNOWN",None]))
    else:
        cls = {"EMAIL":LocalSMTP, "WHATSAPP":LocalWhatsApp}[packet["channel"]]
        result = cls(**packet["route"]).send(packet["contact"], packet["event"], packet["correlation"],
                                             locale=packet["locale"], variables=packet["variables"])
        print(json.dumps([result.outcome,result.message_id]))


class Gateway:
    def __init__(self, db, supervisor, custody, routes, *, challenges=None, leads=None, locales=None):
        self.db, self.supervisor, self.custody = db, supervisor, custody
        self.routes = routes
        self.challenges = challenges or {}
        self.leads, self.locales = leads or {}, locales or {}

    def __call__(self, operation, *, org, attempt, epoch, job=None, user=None, channel=None, until=None, code=None):
        if operation != ("challenge" if self.challenges else "job"):
            return None
        if epoch is None or epoch != revision(org):
            return None
        started = time.monotonic()
        a, i = UUID(attempt), uuid4()
        routes = self.routes[org]
        if operation == "job" and type(job) is int:
            email, wa = (routes[ch].route if ch in routes else None for ch in ("EMAIL","WHATSAPP"))
            prepared = transaction(self.db, "SELECT lifecycle.admit(%s,%s,%s,%s,%s,%s,%s,%s)",
                                   (org,epoch,job,a,i,email,wa,self.leads.get(org,24)))
        elif (operation == "challenge" and job is None and org in self.challenges and channel in routes
              and isinstance(code,str) and len(code)==43):
            prepared = transaction(self.db, "SELECT lifecycle.challenge(%s,%s,%s,%s,%s,%s,%s)",
                                   (org,epoch,user,channel,a,i,datetime.fromisoformat(until)))
        else:
            return None
        if prepared is None:
            return None
        # An exception after admission cannot be treated as proof of process
        # exit. Leave the durable fence intact unless _send actually returns.
        envelope = prepared["envelope"]
        try:
            if job is not None:
                user, channel = prepared["user_id"], prepared["channel"]
            contact = self.custody.call("open",org=org,user=user,channel=channel,value=envelope)
            if not contact:
                raise ValueError("Custody unavailable")
            if job is not None:
                locale = self.locales.get(org, DEFAULT_LOCALE)
                event = prepared["event_type"]
                payload = dict(channel=channel, route=asdict(routes[channel]), contact=contact, event=event,
                               correlation=prepared["correlation"],locale=locale,
                               variables=notification_variables(event,channel,locale,prepared.get("expires_on")))
            else:
                port, token = self.challenges[org]
                payload = dict(port=port,token=token,challenge=dict(org=org,channel=channel,destination=contact,
                               challenge_id=attempt,code=code))
        except Exception:
            # No transport capability for preparation failures. Start a supervised
            # single-use process with no address or payload to witness closure.
            payload = {"abort": True}
            result, message = _send(payload, started+10, self.supervisor, org, i, a, job)
        else:
            deadline = started+10
            if job is None:
                deadline = min(deadline, time.monotonic()+datetime.fromisoformat(until).timestamp()-time.time())
            result, message = _send(payload, deadline, self.supervisor, org, i, a, job)
        transaction(self.db, "SELECT lifecycle.outcome(%s,%s,%s,%s,%s,%s)", (org,a,i,job,result,message))
        if not self.supervisor.call("exited", org=org, incarnation=str(i)):
            raise RuntimeError("Unconfirmed exit")
        if job is None:
            return hashlib.sha256(base64.b64decode(envelope,validate=True)).hexdigest() if result=="ACCEPTED" else None
        return True


def run_settlement(connection, db_options):
    """Gateway-side recovery endpoint. No recipient, content, route or retry input."""
    import psycopg
    from .activation_runtime import serve

    def settle(operation, *, org, attempt, incarnation, job):
        if operation != "unknown":
            return False
        with psycopg.connect(**db_options, autocommit=True) as db:
            return transaction(db, "SELECT lifecycle.outcome(%s,%s,%s,%s,'UNKNOWN',NULL)",
                               (org,UUID(attempt),UUID(incarnation),job))
    serve(connection, settle)


class DrainObserver:
    """Separate channel for the platform. Never share the gateway response stream."""
    def __init__(self, *clients):
        if not clients:
            raise ValueError("Missing observer")
        self.clients = clients

    def __call__(self, org, *, terminate, deadline):
        for client in self.clients:
            if not client.call("drain",org=org,terminate=terminate,deadline=deadline):
                raise RuntimeError("Observer unavailable")


class ExitMonitor:
    """Hold query and termination rights on the single-use job until exit."""
    def __init__(self, options, settlement=None):
        self.options, self.settlement = options, settlement
        self.correlations = {}
        self.requested = set()
        self.handles = {}
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        self.api.OpenJobObjectW.restype = wintypes.HANDLE

    def drain(self, operation, *, org, terminate, deadline):
        if operation != "drain" or self.settlement is None or time.monotonic() >= deadline:
            return False
        for key in tuple(self.handles):
            if key[0]!=org:
                continue
            incarnation = str(key[1])
            if self("exited",org=org,incarnation=incarnation):
                continue
            if not self("empty",org=org,incarnation=incarnation):
                if terminate and key not in self.requested and time.monotonic()<deadline:
                    self.requested.add(key)
                    self.api.TerminateJobObject(self.handles[key],1)
                continue
            attempt,job = self.correlations[key]
            if self.settlement.call("unknown",org=org,incarnation=incarnation,attempt=attempt,job=job):
                self("exited",org=org,incarnation=incarnation)
        return True

    def __call__(self, operation, *, org, incarnation, attempt=None, job=None):
        key = org, UUID(incarnation)
        if operation == "watch":
            if key in self.handles or len(self.handles)>=64:
                return False
            group = wintypes.HANDLE(self.api.OpenJobObjectW(4 | 8, False, ctypes.c_wchar_p(_name(incarnation))))
            if not group:
                return False
            self.handles[key] = group
            self.correlations[key] = (attempt,job)
        elif operation not in ("exited","empty") or key not in self.handles:
            return False
        # JOBOBJECT_BASIC_ACCOUNTING_INFORMATION has four LARGE_INTEGERs
        # followed by page faults, total processes, active and terminated counts.
        counts = (wintypes.DWORD * 12)()
        if not self.api.QueryInformationJobObject(self.handles[key], 1, ctypes.byref(counts),
                                                   ctypes.sizeof(counts), None):
            return False
        if counts[9] != 1 or counts[10] != int(operation=="watch"):
            return False
        if operation in ("watch","empty"):
            return True
        import psycopg
        with psycopg.connect(**self.options, autocommit=True) as db:
            if not transaction(db,"SELECT lifecycle.exited(%s,%s)",key):
                return False
        self.api.CloseHandle(self.handles.pop(key))
        self.correlations.pop(key)
        self.requested.discard(key)
        return True

    def close(self):
        for group in self.handles.values():
            self.api.CloseHandle(group)
        self.handles.clear()


def run_exit_monitor(connection, options, *, control=None, settlement=None):
    from multiprocessing.connection import wait
    from .activation_runtime import PrivateClient, receive, send
    monitor = ExitMonitor(options,PrivateClient(settlement) if settlement else None)
    channels = {connection:monitor}
    if control is not None:
        channels[control] = monitor.drain
    try:
        # Only the separate platform endpoint can request termination.
        # Keep observing even when a gateway dies and its pipe closes.
        while channels:
            for pipe in wait(channels):
                try:
                    request = receive(pipe)
                    try:
                        response = {"ok":True, "result":channels[pipe](**request)}
                    except Exception:
                        response = {"ok":False}
                    send(pipe,response)
                except (EOFError,OSError,ValueError):
                    channels.pop(pipe)
                    pipe.close()
    finally:
        monitor.close()


def run_gateway(connection, db_options, monitor, custody, routes, **options):
    import psycopg
    from .activation_runtime import PrivateClient, serve
    with (psycopg.connect(**db_options, autocommit=True) as db,
          monitor, custody):
        serve(connection, Gateway(db, PrivateClient(monitor), PrivateClient(custody), routes, **options))
